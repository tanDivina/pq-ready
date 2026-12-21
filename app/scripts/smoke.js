// Local smoke run of the Forge app against demo-repo/ with mocked Forge APIs.
// Bitbucket, Jira, KVS and the queue are in-memory fakes (scripts/mock-forge.js); the resolver
// functions, scan job, storage chunking, Jira sync, CBOM and PR guard are the real code.
//
// Usage: node scripts/smoke.js [--json] [--tree]   (--tree forces the file-tree fallback)

import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { readFileSync } from 'node:fs';
import { createService, safeHandlers, handleQueueEvent } from '../src/forge/service.js';
import { fakeBitbucket, fakeJira, fakeDeps, readTree } from './mock-forge.js';
import { createHandlers } from '../src/rovo/forge.js';

const here = dirname(fileURLToPath(import.meta.url));
const DEMO = join(here, '..', '..', 'demo-repo');
const asJson = process.argv.includes('--json');
const treeOnly = process.argv.includes('--tree');

const WS = 'pq-ready-demo';
const SLUG = 'harbor-pay';
const BASE = 'a1b2c3d4e5f6a7b8c9d0a1b2c3d4e5f6a7b8c9d0';
const HEAD = 'f0e1d2c3b4a5f6e7d8c9b0a1f2e3d4c5b6a7f8e9';

// The pushed demo repo excludes pr-change/ (see demo-repo/pr-change/PR.md) and the answer key.
const baseFiles = readTree(DEMO, (p) => p.startsWith('pr-change/') || p === 'EXPECTED.md');
const prPath = 'services/api-gateway/src/auth/keys.ts';
const headFiles = baseFiles.map((f) => (f.path === prPath ? { path: f.path, content: readFileSync(join(DEMO, 'pr-change', prPath)) } : f));

const bb = fakeBitbucket({
  ws: WS, slug: SLUG, commits: { [BASE]: baseFiles, [HEAD]: headFiles }, head: BASE, archive: !treeOnly,
  requireToken: 'demo-token-for-local-smoke-only',
  pullRequests: { 7: { title: 'PAY-1093: encrypt partner card-on-file updates', sourceBranch: 'feature/partner-encryption', source: HEAD, destination: BASE, diffstat: [{ status: 'modified', old: { path: prPath }, new: { path: prPath } }].map((d) => ({ status: d.status, old: d.old, new: d.new })) } },
});
const jr = fakeJira({ projectKey: 'PAY' });
const { deps, pending, backend } = fakeDeps({
  fetch: bb.fetch, jira: jr.jira,
  env: { PQ_DEMO_REPO: `${WS}/${SLUG}`, BB_DEMO_TOKEN: 'demo-token-for-local-smoke-only' },
});
const api = safeHandlers(createService(deps), deps.log);
const ctx = { moduleKey: 'pq-project-page', extension: { project: { key: 'PAY' } } };

function must(r, label) {
  if (!r.ok) { console.error(`FAIL ${label}: ${r.error}`); process.exit(1); }
  return r.data;
}
const out = {};
const log = (...a) => { if (!asJson) console.log(...a); };

const info = must(await api.getContextInfo({}, ctx), 'getContextInfo');
log(`Context: project ${info.projectKey}, admin ${info.isAdmin}, demo repo ${info.demoRepo}, demo token configured ${info.demoTokenConfigured}`);

const t0 = Date.now();
const started = must(await api.startScan({ repo: `https://bitbucket.org/${WS}/${SLUG}/src/main/` }, ctx), 'startScan');
log(`startScan -> ${started.display}, job ${started.jobId}, branch ${started.branch}`);
log(`status before worker: ${must(await api.getScanStatus({ repo: started.repoId }), 'status').state}`);
for (const ev of pending.splice(0)) await handleQueueEvent(ev.body, deps, ev.jobId);
const status = must(await api.getScanStatus({ repo: started.repoId }), 'status');
log(`status after worker: ${status.state} (${status.phase}), ${status.files} files, ${status.findings} findings, method ${status.method}, ${Date.now() - t0} ms`);
if (status.state !== 'done') { console.error('FAIL scan did not finish:', status.error); process.exit(1); }

const dash = must(await api.getScan({ repo: started.repoId, pageSize: 10 }, ctx), 'getScan');
out.dashboard = dash;
log('\n=== Dashboard ===');
log(`${dash.repo.display} @ ${dash.repo.shortCommit} (${dash.repo.branch}), fetched via ${dash.repo.fetchMethod}`);
log(`Readiness score ${dash.score.value}/100`);
for (const l of dash.score.lines) log(`  ${l}`);
log(`Findings ${dash.totals.findings} | HNDL ${dash.totals.hndl} | Shor-broken ${dash.totals.shorBroken} (${dash.totals.shorBrokenProduction} in production) | files ${dash.totals.scannedFiles} scanned, ${dash.totals.skippedFiles} skipped`);
log(`By severity: ${dash.bySeverity.map((s) => `${s.key} ${s.count}`).join(', ')}`);
log(`By primitive: ${dash.byPrimitive.map((s) => `${s.key} ${s.count}`).join(', ')}`);
log(`By algorithm: ${dash.byAlgorithm.map((s) => `${s.algorithm} ${s.count}`).join(', ')}${dash.otherAlgorithms ? `, other ${dash.otherAlgorithms}` : ''}`);
log(`PQ signals: ${dash.pqSignals.map((p) => `${p.algorithm} at ${p.path}:${p.line}${p.counted ? '' : ' (not counted: ' + p.context + ')'}`).join('; ') || 'none'}`);
log(`Findings page ${dash.findings.page}/${dash.findings.pages}:`);
for (const f of dash.findings.items) log(`  ${f.severity.padEnd(8)} ${f.hndl ? 'HNDL ' : '     '}${f.algorithm.padEnd(18)} ${f.path}:${f.line} -> ${f.replaceWith}\n           ${f.url}`);

const filtered = must(await api.getScan({ repo: started.repoId, filters: { severity: ['critical'], hndl: true } }, ctx), 'getScan filtered');
log(`Filter critical + HNDL: ${filtered.findings.total} findings`);

const plan = must(await api.getPlan({ repo: started.repoId }, ctx), 'getPlan');
log('\n=== Migration plan ===');
for (const w of plan.waves) log(`${w.title}: ${w.items.length} items (${w.items.reduce((n, i) => n + i.findings, 0)} findings)`);

const preview = must(await api.previewJiraIssues({ repo: started.repoId }, ctx), 'preview');
log(`\nPreview in PAY: epic type ${preview.epicType && preview.epicType.name}, child type ${preview.childType.name}, parent ${preview.supportsParent}, create ${preview.toCreate}, update ${preview.toUpdate}`);
const run1 = must(await api.createJiraIssues({ repo: started.repoId }, ctx), 'createJiraIssues');
log(`Create run 1: created ${run1.created.length}, updated ${run1.updated.length}, unchanged ${run1.unchanged.length}, errors ${run1.errors.length}`);
const run2 = must(await api.createJiraIssues({ repo: started.repoId }, ctx), 'createJiraIssues again');
log(`Create run 2: created ${run2.created.length}, updated ${run2.updated.length}, unchanged ${run2.unchanged.length}, errors ${run2.errors.length}`);
// Lose the KVS mapping: labels must still prevent duplicates.
await backend.delete(`pq:jira:${started.repoId}:PAY`);
const run3 = must(await api.createJiraIssues({ repo: started.repoId }, ctx), 'createJiraIssues after mapping loss');
log(`Create run 3 (mapping deleted): created ${run3.created.length}, updated ${run3.updated.length}, unchanged ${run3.unchanged.length}; Jira now holds ${jr.issues.size} issues`);
const sample = [...jr.issues.values()].find((i) => i.fields.parent);
log(`Sample issue ${sample.key}: "${sample.fields.summary}" parent ${sample.fields.parent.key}, priority ${sample.fields.priority && sample.fields.priority.name}, labels ${sample.fields.labels.join(', ')}`);

const cbom = must(await api.getCbom({ repo: started.repoId }), 'getCbom');
log(`\nCBOM ${cbom.fileName}: ${cbom.components} components, ${cbom.bytes} bytes, specVersion ${JSON.parse(cbom.json).specVersion}`);

const pr = must(await api.checkPullRequest({ repo: started.repoId, prId: '7' }), 'checkPullRequest');
log(`\n=== PR guard: #${pr.pr.id} ${pr.pr.title} ===`);
log(`Verdict ${pr.verdict}: ${pr.result.message}`);
for (const f of pr.blocking) log(`  BLOCK ${f.path}:${f.line} ${f.algorithm} (${f.severity}) -> ${f.replaceWith}`);

const snip = must(await api.checkSnippet({ code: "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519:prime256v1;", filename: 'nginx.conf' }), 'checkSnippet');
log(`\nSnippet check: ${snip.findings.length} finding(s): ${snip.findings.map((f) => f.algorithm).join(', ')}`);

// Rovo actions read the same KVS records the scan wrote.
const rovo = createHandlers({ getKvs: async () => backend, log: { error: () => {} } });
const rs = await rovo.scanSummary({ repo: `${WS}/${SLUG}` });
log(`\nRovo scanSummary: ${rs.text.split('\n')[0]}`);

const bad = await api.startScan({ repo: 'nobody/missing-repo' }, ctx);
log(`\nError state (missing repo): ${bad.ok ? 'unexpected ok' : bad.error}`);
const nonAdmin = safeHandlers(createService({ ...deps, isAdmin: async () => false }), deps.log);
const denied = await nonAdmin.saveBitbucketCredential({ token: 'ATCTT' + 'x'.repeat(40) });
log(`Error state (non-admin saves token): ${denied.error}`);
const personal = await api.saveBitbucketCredential({ token: 'ATATT' + 'x'.repeat(40) });
log(`Error state (personal Atlassian API token refused): ${personal.ok ? 'unexpected ok' : personal.error}`);
if (personal.ok) throw new Error('personal Atlassian API token was accepted');

const portfolio = must(await api.listRepos(), 'listRepos');
log(`Portfolio: ${portfolio.repos.map((r) => `${r.display} score ${r.score}, ${r.total} findings`).join('; ')}`);
log(`\nBitbucket requests made: ${bb.calls.length}; token never printed.`);

if (asJson) console.log(JSON.stringify({ ...out, plan, run1: { created: run1.created.length }, run2: { created: run2.created.length, unchanged: run2.unchanged.length }, cbom: { components: cbom.components, bytes: cbom.bytes }, pr: { verdict: pr.verdict, blocking: pr.blocking } }, null, 2));
