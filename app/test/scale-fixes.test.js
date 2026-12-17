// Regression tests for the review fixes of Dec 10: KVS size limits on big repos (scan header, skipped
// list, PQ signals, plan), versioned scan parts, portfolio summary records, Jira sync under an
// eventually consistent search and the resolver time limit, Bitbucket 429 handling and the
// file-by-file request budget, and fork pull requests in the PR check.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createStorage, memoryBackend, MAX_SKIPPED_STORED } from '../src/forge/storage.js';
import { createBitbucketClient } from '../src/forge/bitbucket.js';
import { runScanJob } from '../src/forge/scan-job.js';
import { syncPlanToJira } from '../src/forge/jira.js';
import { evaluatePullRequest } from '../src/forge/pr-guard.js';
import { createService } from '../src/forge/service.js';
import { createHandlers, KVS_MAX_BYTES } from '../src/rovo/forge.js';
import { buildMigrationPlan, scanFiles } from '../src/scanner/index.js';
import { fakeBitbucket, fakeJira, fakeDeps } from '../scripts/mock-forge.js';

const B = (s) => Buffer.from(s);
const COMMIT = 'c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00';
const size = (v) => Buffer.byteLength(JSON.stringify(v), 'utf8');

/** n services, each with a handful of RSA/ECDSA/SHA-1 uses, so findings and plan items grow with n. */
function bigRepo(nCrypto, nPlain) {
  const files = [];
  for (let i = 0; i < nCrypto; i++) {
    files.push({
      path: `services/svc-${i}/src/crypto-${i}.js`,
      content: B([
        "const crypto = require('crypto');",
        `crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }); // ${i}`,
        `crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }); // ${i}`,
        `crypto.createHash('sha1').update('x${i}');`,
        `crypto.createSign('RSA-SHA256'); // ${i}`,
        `crypto.createECDH('prime256v1'); // ${i}`,
      ].join('\n') + '\n'),
    });
  }
  for (let i = 0; i < nPlain; i++) files.push({ path: `docs/generated/page-${String(i).padStart(5, '0')}-with-a-long-name.md`, content: B(`# Page ${i}\n`) });
  return files;
}

test('memory backend enforces the 240 KiB KVS value limit', async () => {
  const backend = memoryBackend();
  await assert.rejects(backend.set('k', 'x'.repeat(KVS_MAX_BYTES)), /over the 245760 byte limit/);
  await backend.set('k', 'x'.repeat(1000));
});

test('a 4,200-file repo with 3,000 files over the limit scans and stores within KVS limits', async () => {
  const files = bigRepo(1200, 3000);
  const bb = fakeBitbucket({ ws: 'acme', slug: 'mono', commits: { [COMMIT]: files }, head: COMMIT });
  const backend = memoryBackend();
  const storage = createStorage(backend);
  const out = await runScanJob({ repoId: 'acme:mono' }, { storage, bitbucket: createBitbucketClient({ fetch: bb.fetch }), log: { error() {} } });
  assert.ok(!out.error, out.error);
  for (const [k, v] of backend.data) assert.ok(size(v) <= KVS_MAX_BYTES, `${k} is ${size(v)} bytes`);
  const scan = await storage.getScan('acme:mono');
  assert.ok(scan.findings.length >= 5000, `only ${scan.findings.length} findings`);
  assert.equal(scan.findings.length, out.scan.findings.length);
  assert.equal(scan.skipped.length, MAX_SKIPPED_STORED);
  assert.equal(scan.skippedListTruncated, true);
  assert.equal(Object.values(scan.skippedByReason).reduce((a, b) => a + b, 0), out.scan.skipped.length);
  assert.ok(scan.skippedFiles >= 3000);
  const plan = await storage.getPlan('acme:mono');
  assert.deepEqual(plan, out.plan, 'chunked plan round-trips unchanged');
  assert.ok([...backend.data.keys()].some((k) => k.startsWith('pq:plan:acme:mono:latest:v1:part:')), 'plan was chunked');
  // Rovo reads the same chunked records.
  const h = createHandlers({ getKvs: async () => backend });
  const r = await h.migrationPlan({ repo: 'acme/mono' });
  assert.notEqual(r.data.ok, false, r.text);
});

test('synthetic 5,000-finding plan is chunked and round-trips', async () => {
  const s = scanFiles(bigRepo(1000, 0).map((f) => ({ path: f.path, content: f.content.toString() })), { repo: 'acme/p' });
  assert.ok(s.findings.length >= 5000);
  const plan = buildMigrationPlan(s.findings);
  const backend = memoryBackend();
  const storage = createStorage(backend);
  await storage.writePlan('acme:p', plan);
  assert.deepEqual(await storage.getPlan('acme:p'), plan);
});

test('PQ signals are chunked with findings and survive a round trip', async () => {
  const backend = memoryBackend();
  const storage = createStorage(backend);
  const sig = (i) => ({ ruleId: 'pq', path: `x/${i}.go`, line: i, algorithm: 'ML-KEM-768', snippet: 'm'.repeat(150), context: 'production', language: 'go' });
  const scan = { summary: { total: 0, bySeverity: {}, readinessScore: 90, hndlCount: 0 }, findings: [], pqSignals: Array.from({ length: 3000 }, (_, i) => sig(i)), meta: {} };
  await storage.writeScan('acme:pq', scan);
  for (const [k, v] of backend.data) assert.ok(size(v) <= KVS_MAX_BYTES, k);
  assert.equal((await storage.getScan('acme:pq')).pqSignals.length, 3000);
  assert.equal((await storage.getScanSummary('acme:pq')).pqProduction, 3000);
});

test('rescans write a new parts version and delete the old one; old header stays consistent meanwhile', async () => {
  const backend = memoryBackend();
  const storage = createStorage(backend);
  const finding = (i, tag) => ({ id: `${tag}${i}`, path: `p/${i}.js`, line: i, snippet: tag.repeat(900), severity: 'low' });
  const scanA = { summary: { tag: 'A' }, findings: Array.from({ length: 600 }, (_, i) => finding(i, 'a')) };
  await storage.writeScan('acme:v', scanA);
  const v1 = [...backend.data.keys()].filter((k) => k.includes(':v1:part:'));
  assert.ok(v1.length >= 3);
  // Simulate a reader during the next write: new parts exist, header still points at v1.
  const headerA = await backend.get('pq:scan:acme:v:latest');
  await backend.set('pq:scan:acme:v:latest:v2:part:0', { findings: [finding(1, 'b')], pqSignals: [] });
  const mid = await storage.getScan('acme:v');
  assert.equal(mid.findings.length, 600);
  assert.equal(mid.summary.tag, 'A');
  assert.equal(headerA.partsVersion, 1);
  const scanB = { summary: { tag: 'B' }, findings: Array.from({ length: 700 }, (_, i) => finding(i, 'b')) };
  await storage.writeScan('acme:v', scanB);
  assert.equal([...backend.data.keys()].filter((k) => k.includes(':v1:part:')).length, 0);
  const back = await storage.getScan('acme:v');
  assert.equal(back.findings.length, 700);
  assert.equal(back.summary.tag, 'B');
});

test('listRepos reads summary records, not whole scans', async () => {
  const bb = fakeBitbucket({ ws: 'acme', slug: 'api', commits: { [COMMIT]: bigRepo(3, 0) }, head: COMMIT });
  const { deps, backend } = fakeDeps({ fetch: bb.fetch, jira: fakeJira().jira });
  await runScanJob({ repoId: 'acme:api' }, { storage: deps.storage, bitbucket: createBitbucketClient({ fetch: bb.fetch }), log: { error() {} } });
  const reads = [];
  const get = backend.get.bind(backend);
  backend.get = async (k) => { reads.push(k); return get(k); };
  const { repos } = await createService(deps).listRepos();
  assert.equal(repos.length, 1);
  assert.ok(repos[0].total > 0);
  assert.ok(reads.includes('pq:summary:acme:api'));
  assert.ok(!reads.includes('pq:scan:acme:api:latest'));
});

function planFor(n = 3) {
  const s = scanFiles(bigRepo(n, 0).map((f) => ({ path: f.path, content: f.content.toString() })), { repo: 'acme/api' });
  return buildMigrationPlan(s.findings);
}

test('Jira sync keeps mappings the eventually consistent search missed (no duplicates)', async () => {
  const jr = fakeJira({ projectKey: 'PAY' });
  const storage = createStorage(memoryBackend());
  const plan = planFor();
  await syncPlanToJira({ jira: jr.jira, storage, repoId: 'acme:api', projectKey: 'PAY', plan });
  const n = jr.issues.size;
  jr.staleSearch = true; // search index has not caught up
  const r = await syncPlanToJira({ jira: jr.jira, storage, repoId: 'acme:api', projectKey: 'PAY', plan });
  assert.equal(r.created.length, 0);
  assert.equal(jr.issues.size, n);
  // A really deleted issue (404 on GET) is still recreated, once.
  jr.issues.delete([...jr.issues.keys()].at(-1));
  const r2 = await syncPlanToJira({ jira: jr.jira, storage, repoId: 'acme:api', projectKey: 'PAY', plan });
  assert.equal(r2.created.length, 1);
  assert.equal(jr.issues.size, n);
});

test('Jira sync stops at the time budget, saves what it created, and a second run finishes without duplicates', async () => {
  const jr = fakeJira({ projectKey: 'PAY' });
  const storage = createStorage(memoryBackend());
  const plan = planFor(40);
  const total = plan.waves.reduce((k, w) => k + w.items.length, 0) + plan.waves.filter((w) => w.items.length).length;
  let t = 0;
  const r1 = await syncPlanToJira({ jira: jr.jira, storage, repoId: 'acme:api', projectKey: 'PAY', plan, budgetMs: 0, clock: () => (t += 1) });
  assert.equal(r1.partial, true);
  assert.ok(r1.remaining > 0);
  const map = await storage.getJiraMap('acme:api', 'PAY');
  assert.equal(Object.keys(map.epics).length + Object.keys(map.items).length, r1.created.length, 'created keys were saved');
  jr.staleSearch = true;
  const r2 = await syncPlanToJira({ jira: jr.jira, storage, repoId: 'acme:api', projectKey: 'PAY', plan });
  assert.equal(r2.partial, false);
  assert.equal(jr.issues.size, total);
});

test('Jira sync refuses to run twice at once', async () => {
  const jr = fakeJira({ projectKey: 'PAY' });
  const storage = createStorage(memoryBackend());
  assert.equal(await storage.acquireLock('jira:acme:api:PAY', 60_000), true);
  await assert.rejects(syncPlanToJira({ jira: jr.jira, storage, repoId: 'acme:api', projectKey: 'PAY', plan: planFor() }), /already creating/);
  await storage.releaseLock('jira:acme:api:PAY');
  const r = await syncPlanToJira({ jira: jr.jira, storage, repoId: 'acme:api', projectKey: 'PAY', plan: planFor() });
  assert.ok(r.created.length > 0);
});

function res(status, body, headers = {}) {
  return { ok: status >= 200 && status < 300, status, headers: { get: (k) => headers[k.toLowerCase()] ?? null }, async json() { return body; } };
}

test('Bitbucket client retries a 429 with a short Retry-After and fails fast on a long one', async () => {
  const waits = [];
  let n = 0;
  const repo = { full_name: 'a/b', is_private: false, mainbranch: { name: 'main' } };
  const short = createBitbucketClient({ fetch: async () => (n++ === 0 ? res(429, {}, { 'retry-after': '1' }) : res(200, repo)), sleep: async (ms) => waits.push(ms) });
  assert.equal((await short.getRepo('a', 'b')).mainBranch, 'main');
  assert.deepEqual(waits, [1000]);
  const long = createBitbucketClient({ fetch: async () => res(429, {}, { 'retry-after': '3600' }), sleep: async (ms) => waits.push(ms) });
  await assert.rejects(long.getRepo('a', 'b'), /rate limit/);
  assert.deepEqual(waits, [1000]);
});

test('file-by-file fallback refuses anonymous scans over the request budget and narrows token scans', async () => {
  const files = bigRepo(0, 120);
  const anon = fakeBitbucket({ ws: 'acme', slug: 'big', commits: { [COMMIT]: files }, head: COMMIT, archive: false });
  const phases = [];
  await assert.rejects(
    createBitbucketClient({ fetch: anon.fetch }).fetchFiles('acme', 'big', COMMIT, { onPhase: (p) => phases.push(p) }),
    /anonymous limit of 60 per hour/,
  );
  assert.match(phases[0], /one by one/);
  const tok = fakeBitbucket({ ws: 'acme', slug: 'big', commits: { [COMMIT]: files }, head: COMMIT, archive: false, requireToken: 'tok-1234567890abcdef' });
  const client = createBitbucketClient({ fetch: tok.fetch, credential: { kind: 'access-token', token: 'tok-1234567890abcdef' }, limits: { treeBudgetToken: 60 } });
  const out = await client.fetchFiles('acme', 'big', COMMIT);
  assert.equal(out.method, 'tree');
  assert.ok(out.files.length > 0 && out.files.length < 120);
  assert.ok(out.requests <= 60, `${out.requests} requests`);
  assert.ok(out.skipped.some((s) => /request budget/.test(s.reason)));
});

test('PR check reads head files from the fork and does not pass files it could not read', async () => {
  const head = 'h'.repeat(40);
  const base = 'b'.repeat(40);
  const reads = [];
  const rsa = "require('crypto').generateKeyPairSync('rsa', { modulusLength: 2048 });\n";
  const fork = {
    async getPullRequest() { return { id: 3, title: 't', sourceCommit: head, destinationCommit: base, sourceRepo: 'contrib/harbor-fork' }; },
    async getPullRequestDiffstat() { return [{ status: 'added', newPath: 'src/a.js' }]; },
    async getFile(ws, slug, commit, path) { reads.push(`${ws}/${slug}@${commit.slice(0, 1)}:${path}`); return ws === 'contrib' ? rsa : null; },
  };
  const r = await evaluatePullRequest({ bitbucket: fork, ws: 'acme', slug: 'harbor', prId: 3 });
  assert.deepEqual(reads, ['contrib/harbor-fork@h:src/a.js']);
  assert.equal(r.verdict, 'block');
  // Same PR, but the head file cannot be read: not a silent pass.
  const missing = { ...fork, async getFile() { return null; } };
  const r2 = await evaluatePullRequest({ bitbucket: missing, ws: 'acme', slug: 'harbor', prId: 3 });
  assert.equal(r2.verdict, 'warn');
  assert.deepEqual(r2.unreadable, ['src/a.js']);
  assert.match(r2.result.message, /could not be read/);
});
