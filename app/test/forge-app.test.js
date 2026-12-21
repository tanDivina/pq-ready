// Tests for the Forge app layer (app/src/forge): tar reader, repo ids, chunked storage, the scan job
// over a fake Bitbucket (archive and tree fallback), Jira sync idempotency, PR guard, dashboard,
// resolver error handling. No network, no Forge runtime.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { gzipSync } from 'node:zlib';
import { readTarGz, writeTar } from '../src/forge/tar.js';
import { parseRepo, UserError } from '../src/forge/keys.js';
import { createStorage, memoryBackend, kvsBackend } from '../src/forge/storage.js';
import { createBitbucketClient, authHeader } from '../src/forge/bitbucket.js';
import { runScanJob } from '../src/forge/scan-job.js';
import { buildDashboard, filterFindings } from '../src/forge/dashboard.js';
import { syncPlanToJira, previewSync } from '../src/forge/jira.js';
import { markdownToAdf } from '../src/forge/adf.js';
import { evaluateFiles, mergeCheckResult } from '../src/forge/pr-guard.js';
import { createService, safeHandlers, handleQueueEvent } from '../src/forge/service.js';
import { createHandlers } from '../src/rovo/forge.js';
import { buildMigrationPlan, scanFiles } from '../src/scanner/index.js';
import { fakeBitbucket, fakeJira, fakeDeps } from '../scripts/mock-forge.js';

const B = (s) => Buffer.from(s);
const REPO_FILES = [
  { path: 'src/tls.js', content: B("const tls = require('tls');\ntls.createServer({ minVersion: 'TLSv1', ecdhCurve: 'prime256v1' });\n") },
  { path: 'src/keys.js', content: B("const { generateKeyPairSync } = require('crypto');\ngenerateKeyPairSync('rsa', { modulusLength: 2048 });\n") },
  { path: 'src/hash.py', content: B('import hashlib\nhashlib.md5(data).hexdigest()\n') },
  { path: 'test/keys.test.js', content: B("crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });\n") },
  { path: 'assets/logo.png', content: Buffer.from([0x89, 0x50, 0x4e, 0x47, 0, 0, 0]) },
  { path: `deep/${'very-long-directory-name/'.repeat(5)}config.go`, content: B('package main\nimport "crypto/rsa"\nfunc f() { rsa.GenerateKey(rand.Reader, 2048) }\n') },
];
const COMMIT = 'c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00';

test('tar reader round-trips files, long names and strips the archive root', () => {
  const gz = gzipSync(writeTar(REPO_FILES.map((f) => ({ path: f.path, content: f.content })), 'ws-repo-abc'));
  const { files } = readTarGz(gz, { maxFileBytes: 1024 });
  assert.deepEqual(files.map((f) => f.path).sort(), REPO_FILES.map((f) => f.path).sort());
  const long = files.find((f) => f.path.endsWith('config.go'));
  assert.ok(long.path.length > 100);
  assert.match(long.data.toString(), /rsa\.GenerateKey/);
  const { skipped } = readTarGz(gz, { maxFileBytes: 10 });
  assert.ok(skipped.length >= 4);
});

test('parseRepo accepts slash, colon and URLs; rejects junk', () => {
  assert.equal(parseRepo('acme/payments').repoId, 'acme:payments');
  assert.equal(parseRepo('acme:payments').display, 'acme/payments');
  assert.equal(parseRepo('https://bitbucket.org/acme/payments-api/src/main/').repoId, 'acme:payments-api');
  assert.throws(() => parseRepo('just-one-part'), UserError);
  assert.throws(() => parseRepo(''), UserError);
});

test('storage chunks big scans, reassembles them and cleans stale parts', async () => {
  const backend = memoryBackend();
  const storage = createStorage(backend);
  const finding = (i) => ({ id: `f${i}`, path: `p/${i}.js`, line: i, snippet: 'x'.repeat(900), severity: 'low' });
  const big = { summary: {}, findings: Array.from({ length: 600 }, (_, i) => finding(i)) };
  const r = await storage.writeScan('acme:big', big);
  assert.ok(r.parts >= 3);
  for (const [k, v] of backend.data) assert.ok(JSON.stringify(v).length < 240 * 1024, `${k} too big`);
  const back = await storage.getScan('acme:big');
  assert.equal(back.findings.length, 600);
  assert.equal(back.findingsParts, undefined);
  await storage.writeScan('acme:big', { summary: {}, findings: [finding(1)] });
  assert.equal([...backend.data.keys()].filter((k) => k.includes(':part:')).length, 0);
  assert.equal((await storage.getScan('acme:big')).findings.length, 1);
});

test('auth header: bearer for access tokens only, never basic auth with personal credentials', () => {
  assert.equal(authHeader({ kind: 'access-token', token: 'abc' }), 'Bearer abc');
  assert.equal(authHeader({ kind: 'api-token', token: 'abc', email: 'a@b.c' }), undefined, 'legacy API token is not used');
  assert.equal(authHeader({ kind: 'access-token', token: 'abc', email: 'a@b.c' }), undefined, 'no email-bound credentials');
  assert.equal(authHeader(null), undefined);
});

test('saveBitbucketCredential: only Bitbucket access tokens, personal credentials refused', async () => {
  const bb = fakeBitbucket({ ws: 'acme', slug: 'api', commits: { [COMMIT]: REPO_FILES }, head: COMMIT });
  const { deps, backend } = fakeDeps({ fetch: bb.fetch, jira: fakeJira().jira });
  const api = safeHandlers(createService(deps), deps.log);
  const ATATT = 'ATATT3xFfGF0' + 'a'.repeat(40);
  const refused = [
    [{ token: ATATT }, /personal Atlassian API token/],
    [{ kind: 'access-token', token: ATATT }, /personal Atlassian API token/],
    [{ kind: 'api-token', token: 'ATCTT3xFfGN0' + 'b'.repeat(40), email: 'a@b.c' }, /only accepts a Bitbucket/],
    [{ token: 'ATCTT3xFfGN0' + 'b'.repeat(40), email: 'a@b.c' }, /does not take an email/],
    [{ token: 'ATCTT3xFfGN0' + 'b'.repeat(40), password: 'hunter2hunter2' }, /does not take an email/],
    [{ token: 'someone@example.com' }, /email or password/],
    [{ token: 'user:app-password-value-123' }, /email or password/],
    [{ token: 'short' }, /does not look like/],
  ];
  for (const [payload, re] of refused) {
    const r = await api.saveBitbucketCredential(payload);
    assert.equal(r.ok, false, JSON.stringify(Object.keys(payload)));
    assert.match(r.error, re);
    assert.ok(!r.error.includes(payload.token), 'token not echoed in the error');
  }
  assert.equal(backend.secrets.size, 0, 'nothing saved');

  const good = await api.saveBitbucketCredential({ token: 'ATCTT3xFfGN0' + 'c'.repeat(40) });
  assert.equal(good.ok, true);
  assert.equal(good.data.warning, undefined);
  assert.deepEqual(Object.keys([...backend.secrets.values()][0]).sort(), ['kind', 'token']);
  assert.equal([...backend.secrets.values()][0].kind, 'access-token');

  const odd = await api.saveBitbucketCredential({ token: 'x'.repeat(40) });
  assert.equal(odd.ok, true, 'unknown prefix is accepted');
  assert.match(odd.data.warning, /ATCTT/);
});

test('legacy Atlassian API token in storage is deleted and flagged, never used', async () => {
  const bb = fakeBitbucket({ ws: 'acme', slug: 'api', commits: { [COMMIT]: REPO_FILES }, head: COMMIT });
  const seen = [];
  const fetch = (url, init = {}) => { seen.push((init.headers || {}).Authorization); return bb.fetch(url, init); };
  const { deps, backend } = fakeDeps({ fetch, jira: fakeJira().jira });
  await deps.storage.setSecret({ kind: 'api-token', token: 'ATATT-legacy-token-value', email: 'admin@example.com' });
  await deps.storage.setSettings({ hasToken: true, tokenKind: 'api-token', tokenSavedAt: '2026-11-01T00:00:00Z' });
  const api = safeHandlers(createService(deps), deps.log);

  const ctxInfo = await api.getContextInfo({}, {});
  assert.equal(ctxInfo.data.hasToken, false);
  assert.equal(backend.secrets.size, 0, 'legacy secret deleted on first read');
  const settings = await api.getSettings();
  assert.equal(settings.data.hasToken, false);
  assert.equal(settings.data.legacyTokenRemoved, true);
  assert.ok(!JSON.stringify(settings).includes('legacy-token-value'));
  assert.ok(!JSON.stringify(settings).includes('admin@example.com'));

  const saved = await api.saveBitbucketCredential({ token: 'ATCTT3xFfGN0' + 'd'.repeat(40) });
  assert.equal(saved.ok, true);
  assert.equal((await api.getSettings()).data.legacyTokenRemoved, false, 'notice cleared after a new token');
  assert.ok(!seen.some((h) => h && h.startsWith('Basic ')));
});

test('legacy secret read during a scan falls back to anonymous', async () => {
  const { deps, backend } = fakeDeps({ fetch: async () => ({}), jira: fakeJira().jira });
  await deps.storage.setSecret({ kind: 'api-token', token: 'ATATT-legacy-token-value', email: 'admin@example.com' });
  const { credentialFor } = await import('../src/forge/service.js');
  const r = await credentialFor(deps, 'acme:api');
  assert.equal(r.credential, null);
  assert.equal(r.source, 'anonymous');
  assert.equal(backend.secrets.size, 0);
  assert.equal((await deps.storage.getSettings()).legacyTokenRemoved, true);
});

async function runJob({ archive = true }) {
  const bb = fakeBitbucket({ ws: 'acme', slug: 'api', commits: { [COMMIT]: REPO_FILES }, head: COMMIT, archive });
  const storage = createStorage(memoryBackend());
  const client = createBitbucketClient({ fetch: bb.fetch });
  const out = await runScanJob({ repoId: 'acme:api' }, { storage, bitbucket: client, log: { error() {} } });
  return { out, storage, bb };
}

test('scan job via archive stores scan, plan, index and job state', async () => {
  const { out, storage } = await runJob({ archive: true });
  assert.ok(!out.error, out.error);
  const job = await storage.getJob('acme:api');
  assert.equal(job.state, 'done');
  assert.equal(job.method, 'archive');
  assert.equal(job.commit, COMMIT);
  const scan = await storage.getScan('acme:api');
  assert.ok(scan.summary.total >= 4);
  assert.ok(scan.findings.some((f) => f.path.endsWith('config.go')));
  assert.equal(scan.meta.repoId, 'acme:api');
  assert.deepEqual(await storage.getIndex(), ['acme:api']);
  assert.ok((await storage.getPlan('acme:api')).waves.length === 3);
});

test('scan job falls back to the file tree and finds the same findings', async () => {
  const a = await runJob({ archive: true });
  const t = await runJob({ archive: false });
  const ids = async (s) => (await s.getScan('acme:api')).findings.map((f) => f.id).sort();
  assert.equal((await t.storage.getJob('acme:api')).method, 'tree');
  assert.deepEqual(await ids(t.storage), await ids(a.storage));
});

test('scan job records a readable error for a missing repo', async () => {
  const bb = fakeBitbucket({ ws: 'acme', slug: 'api', commits: {}, head: COMMIT });
  const storage = createStorage(memoryBackend());
  const out = await runScanJob({ repoId: 'acme:nope' }, { storage, bitbucket: createBitbucketClient({ fetch: bb.fetch }), log: { error() {} } });
  assert.match(out.error, /not found/);
  assert.equal((await storage.getJob('acme:nope')).state, 'error');
});

test('dashboard: score formula lines match the summary, filters and links work', async () => {
  const { storage } = await runJob({});
  const scan = await storage.getScan('acme:api');
  const d = buildDashboard(scan, null, { repoId: 'acme:api', filters: { severity: ['high', 'bogus'] } });
  assert.equal(d.score.value, scan.summary.readinessScore);
  assert.ok(d.score.lines.at(-1).endsWith(`= ${scan.summary.readinessScore}`));
  assert.deepEqual(d.findings.filters.severity, ['high']);
  assert.ok(d.findings.items.every((f) => f.severity === 'high'));
  assert.ok(d.findings.items.every((f) => f.url.startsWith(`https://bitbucket.org/acme/api/src/${COMMIT}/`) && /#lines-\d+$/.test(f.url)));
  assert.equal(filterFindings(scan.findings, { context: ['test'] }).every((f) => f.context === 'test'), true);
});

function planFor() {
  const s = scanFiles(REPO_FILES.map((f) => ({ path: f.path, content: f.content.toString('utf8') })), { repo: 'acme/api' });
  return buildMigrationPlan(s.findings);
}

test('Jira sync creates epics and children once, then is idempotent', async () => {
  const jr = fakeJira({ projectKey: 'PAY' });
  const storage = createStorage(memoryBackend());
  const plan = planFor();
  const items = plan.waves.reduce((n, w) => n + w.items.length, 0);
  const epics = plan.waves.filter((w) => w.items.length).length;
  const pre = await previewSync({ jira: jr.jira, storage, repoId: 'acme:api', projectKey: 'PAY', plan });
  assert.equal(pre.toCreate, items + epics);
  const r1 = await syncPlanToJira({ jira: jr.jira, storage, repoId: 'acme:api', projectKey: 'PAY', plan });
  assert.equal(r1.created.length, items + epics);
  assert.equal(r1.errors.length, 0);
  const child = [...jr.issues.values()].find((i) => i.fields.parent);
  assert.ok(child, 'children are linked to their epic');
  const r2 = await syncPlanToJira({ jira: jr.jira, storage, repoId: 'acme:api', projectKey: 'PAY', plan });
  assert.equal(r2.created.length, 0);
  assert.equal(r2.unchanged.length, items + epics);
  // A changed plan item title is an update, not a new issue.
  const changed = structuredClone(plan);
  changed.waves.find((w) => w.items.length).items[0].title += ' (edited)';
  const r3 = await syncPlanToJira({ jira: jr.jira, storage, repoId: 'acme:api', projectKey: 'PAY', plan: changed });
  assert.equal(r3.created.length, 0);
  assert.equal(r3.updated.length, 1);
  assert.equal(jr.issues.size, items + epics);
});

test('Jira sync recovers from a lost mapping through labels and recreates deleted issues', async () => {
  const jr = fakeJira({ projectKey: 'PAY' });
  const backend = memoryBackend();
  const storage = createStorage(backend);
  const plan = planFor();
  await syncPlanToJira({ jira: jr.jira, storage, repoId: 'acme:api', projectKey: 'PAY', plan });
  const n = jr.issues.size;
  await backend.delete('pq:jira:acme:api:PAY');
  const r = await syncPlanToJira({ jira: jr.jira, storage, repoId: 'acme:api', projectKey: 'PAY', plan });
  assert.equal(r.created.length, 0);
  assert.equal(jr.issues.size, n);
  const victim = [...jr.issues.keys()].at(-1);
  jr.issues.delete(victim);
  const r2 = await syncPlanToJira({ jira: jr.jira, storage, repoId: 'acme:api', projectKey: 'PAY', plan });
  assert.equal(r2.created.length, 1);
});

test('Jira sync falls back to labels when parent is rejected or there is no epic type', async () => {
  const plan = planFor();
  const jr = fakeJira({ projectKey: 'PAY', parentRejected: true });
  const r = await syncPlanToJira({ jira: jr.jira, storage: createStorage(memoryBackend()), repoId: 'acme:api', projectKey: 'PAY', plan });
  assert.equal(r.errors.length, 0);
  assert.equal(r.parentLinked, false);
  const noEpic = fakeJira({ projectKey: 'PAY', withEpic: false });
  const r2 = await syncPlanToJira({ jira: noEpic.jira, storage: createStorage(memoryBackend()), repoId: 'acme:api', projectKey: 'PAY', plan });
  assert.equal(r2.errors.length, 0);
  assert.ok([...noEpic.issues.values()].every((i) => !i.fields.parent && i.fields.labels.includes('pq-ready')));
});

test('markdown to ADF keeps bold, code, lists and hard breaks', () => {
  const adf = markdownToAdf('**Why:** it breaks  \n**Fix:** `ML-KEM`\n\n- `a.js:1` RSA\n- b\n\nhttps://csrc.nist.gov/pubs/fips/203/final');
  assert.equal(adf.type, 'doc');
  const [p, list, link] = adf.content;
  assert.equal(p.content[0].marks[0].type, 'strong');
  assert.ok(p.content.some((n) => n.type === 'hardBreak'));
  assert.ok(p.content.some((n) => n.marks && n.marks[0].type === 'code'));
  assert.equal(list.type, 'bulletList');
  assert.equal(list.content.length, 2);
  assert.equal(link.content[0].marks[0].type, 'link');
});

test('PR guard blocks new production RSA and passes when nothing is added', () => {
  const base = [{ path: 'src/a.ts', content: "export const x = 1;\n" }];
  const head = [{ path: 'src/a.ts', content: "import { generateKeyPairSync } from 'node:crypto';\nexport const k = generateKeyPairSync('rsa', { modulusLength: 4096 });\n" }];
  const ev = evaluateFiles(base, head);
  assert.equal(ev.verdict, 'block');
  const res = mergeCheckResult(ev);
  assert.equal(res.success, false);
  assert.match(res.message, /src\/a\.ts:2/);
  assert.ok(res.message.length <= 1000);
  const same = evaluateFiles(head, head);
  assert.equal(same.verdict, 'pass');
  assert.equal(mergeCheckResult(same).success, true);
  const testOnly = evaluateFiles([], [{ path: 'test/a.test.ts', content: head[0].content }]);
  assert.equal(testOnly.verdict, 'warn');
});

test('service: queue flow, Rovo reads the same records, admin-only settings, token never echoed', async () => {
  const bb = fakeBitbucket({ ws: 'acme', slug: 'api', commits: { [COMMIT]: REPO_FILES }, head: COMMIT, requireToken: 'secret-token-value-123456' });
  const jr = fakeJira({ projectKey: 'PAY' });
  const { deps, pending, backend } = fakeDeps({ fetch: bb.fetch, jira: jr.jira });
  const api = safeHandlers(createService(deps), deps.log);
  const ctx = { extension: { project: { key: 'PAY' } } };

  const denied = await api.startScan({ repo: 'acme/api' }, ctx);
  assert.equal(denied.ok, false);
  assert.match(denied.error, /token/);

  const saved = await api.saveBitbucketCredential({ kind: 'access-token', token: 'secret-token-value-123456', testRepo: 'acme/api' });
  assert.equal(saved.ok, true);
  assert.ok(!JSON.stringify(saved).includes('secret-token-value'));
  const settings = await api.getSettings();
  assert.ok(!JSON.stringify(settings).includes('secret-token-value'));
  assert.ok(![...backend.data.values()].some((v) => JSON.stringify(v).includes('secret-token-value')), 'token only in secret storage');

  const started = await api.startScan({ repo: 'acme/api' }, ctx);
  assert.equal(started.ok, true);
  const again = await api.startScan({ repo: 'acme/api' }, ctx);
  assert.equal(again.data.alreadyRunning, true);
  for (const ev of pending.splice(0)) await handleQueueEvent(ev.body, deps, ev.jobId);
  assert.equal((await api.getScanStatus({ repo: 'acme/api' })).data.state, 'done');
  const dash = await api.getScan({ repo: 'acme:api' });
  assert.equal(dash.data.found, true);

  const rovo = createHandlers({ getKvs: async () => backend, log: { error() {} } });
  const summary = await rovo.scanSummary({ repo: 'acme/api' });
  assert.equal(summary.data.found, true);
  assert.equal(summary.data.summary.readinessScore, dash.data.score.value);

  const created = await api.createJiraIssues({ repo: 'acme/api' }, ctx);
  assert.equal(created.ok, true);
  assert.ok(created.data.created.length > 0);
  const plan = await api.getPlan({ repo: 'acme/api' }, ctx);
  assert.ok(plan.data.waves.flatMap((w) => w.items).every((i) => i.issueKey));

  const cbom = await api.getCbom({ repo: 'acme/api' });
  assert.equal(JSON.parse(cbom.data.json).specVersion, '1.6');

  const nonAdmin = safeHandlers(createService({ ...deps, isAdmin: async () => false }), deps.log);
  assert.equal((await nonAdmin.saveSettings({ maxFiles: 100 })).ok, false);
  assert.equal((await nonAdmin.deleteBitbucketCredential()).ok, false);

  assert.equal((await nonAdmin.deleteStoredResults()).ok, false);
  assert.ok((await api.getScan({ repo: 'acme:api' })).data.found, 'non-admin delete changed nothing');

  const wiped = await api.deleteStoredResults();
  assert.equal(wiped.ok, true);
  assert.ok(wiped.data.deleted > 0);
  assert.deepEqual([...backend.data.keys()], ['pq:settings'], 'only the settings record is left');
  assert.equal((await api.getScan({ repo: 'acme:api' })).data.found, false);
  assert.equal((await api.getSettings()).data.hasToken, true, 'saved token kept');
  assert.equal((await rovo.scanSummary({ repo: 'acme/api' })).data.found, false);

  const noProject = await api.createJiraIssues({ repo: 'acme/api' }, {});
  assert.equal(noProject.ok, false);
  const crash = await safeHandlers({ boom: async () => { throw new Error('internal detail'); } }, { error() {} }).boom();
  assert.equal(crash.ok, false);
  assert.ok(!crash.error.includes('internal detail'));
});

test('demo token is used only for the configured demo repo', async () => {
  const bb = fakeBitbucket({ ws: 'demo', slug: 'repo', commits: { [COMMIT]: REPO_FILES }, head: COMMIT, requireToken: 'demo-token-abcdefghijkl' });
  const { deps } = fakeDeps({ fetch: bb.fetch, jira: fakeJira().jira, env: { PQ_DEMO_REPO: 'demo/repo', BB_DEMO_TOKEN: 'demo-token-abcdefghijkl' } });
  const api = safeHandlers(createService(deps), deps.log);
  assert.equal((await api.startScan({ repo: 'demo/repo' })).ok, true);
  const other = await api.startScan({ repo: 'demo/other' });
  assert.equal(other.ok, false);
});

test('kvsBackend.listKeys pages through kvs.query with beginsWith and a cursor', async () => {
  const all = Array.from({ length: 230 }, (_, i) => `pq:k${String(i).padStart(3, '0')}`).concat(['other:x']);
  const calls = [];
  const fakeKvs = {
    query() {
      const st = {};
      const q = {
        where(field, cond) { st.field = field; st.cond = cond; return q; },
        limit(n) { st.limit = n; return q; },
        cursor(c) { st.cursor = c; return q; },
        async getMany() {
          calls.push({ ...st });
          const matching = all.filter((k) => k.startsWith(st.cond.prefix));
          const start = st.cursor ? Number(st.cursor) : 0;
          const page = matching.slice(start, start + st.limit);
          const next = start + st.limit < matching.length ? String(start + st.limit) : undefined;
          return { results: page.map((key) => ({ key, value: 1 })), nextCursor: next };
        },
      };
      return q;
    },
  };
  const where = { beginsWith: (prefix) => ({ prefix }) };
  const keys = await kvsBackend(fakeKvs, where).listKeys('pq:');
  assert.equal(keys.length, 230);
  assert.equal(calls.length, 3);
  assert.ok(calls.every((c) => c.field === 'key' && c.limit === 100));
});
