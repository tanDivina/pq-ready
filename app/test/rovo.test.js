import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanFiles, buildMigrationPlan } from '../src/scanner/index.js';
import { RECS } from '../src/scanner/recommendations.js';
import {
  scanSummary, listFindings, explainFinding, migrationPlan, checkSnippet,
  memoryStore, DEFAULT_KEYS, TOOL_SCHEMAS, TOOLS, explain,
} from '../src/rovo/index.js';
import { hintFamily } from '../src/rovo/explain.js';
import { loadRepo } from './helpers/load.js';

const REPO = 'acme/payments';
const scan = scanFiles(loadRepo('repo'), { repo: REPO, commit: 'abc123' });

function storeWith(extra = {}) {
  // Index order: writers append, so REPO (last) is the most recently indexed.
  return memoryStore({ [DEFAULT_KEYS.index]: ['acme/web', REPO], [DEFAULT_KEYS.latest(REPO)]: scan, ...extra });
}

/** Spy store: records every key read and rejects writes. */
function spyStore(inner) {
  const reads = [];
  return { reads, async get(k) { reads.push(k); return inner.get(k); }, async set() { throw new Error('tools must not write'); } };
}

const EM_DASH = /\u2014/;

test('fixture scan has the material the tools need', () => {
  assert.ok(scan.findings.length > 20);
  assert.ok(scan.findings.some((f) => f.hndl));
});

test('scanSummary reports score, counts, HNDL and top risks from storage', async () => {
  const store = spyStore(storeWith());
  const r = await scanSummary({ repo: REPO }, { store });
  assert.equal(r.data.found, true);
  assert.equal(r.data.summary.readinessScore, scan.summary.readinessScore);
  assert.equal(r.data.topRisks.length, 5);
  assert.equal(r.data.topRisks[0].severity, 'critical');
  assert.match(r.text, new RegExp(`readiness score ${scan.summary.readinessScore}/100`));
  assert.match(r.text, new RegExp(`${scan.summary.hndlCount} are exposed to harvest-now-decrypt-later`));
  assert.deepEqual(store.reads, [DEFAULT_KEYS.index, DEFAULT_KEYS.latest(REPO)]);
});

test('scanSummary without repo picks the most recently indexed repo and says so', async () => {
  const r = await scanSummary({}, { store: storeWith() });
  assert.equal(r.data.repo, REPO);
  assert.match(r.text, /No repo given, so this uses acme\/payments \(most recently indexed\)\. Also scanned: acme\/web\./);
  // the newest entry wins even when an older repo also has a scan
  const both = memoryStore({ [DEFAULT_KEYS.index]: [REPO, 'acme/web'], [DEFAULT_KEYS.latest(REPO)]: scan, [DEFAULT_KEYS.latest('acme/web')]: scan });
  assert.equal((await scanSummary({}, { store: both })).data.repo, 'acme/web');
});

test('missing scans give a helpful message, not a throw', async () => {
  const empty = await scanSummary({}, { store: memoryStore() });
  assert.equal(empty.data.found, false);
  assert.match(empty.text, /No scans stored yet/);
  const other = await listFindings({ repo: 'acme/web' }, { store: storeWith() });
  assert.match(other.text, /No scan stored for acme\/web yet/);
  await assert.rejects(() => scanSummary({}, {}), /store/);
});

test('listFindings filters by severity, primitive, path, hndl and sorts by severity', async () => {
  const store = storeWith();
  const all = await listFindings({ repo: REPO, limit: 100 }, { store });
  assert.equal(all.data.total, scan.findings.length);
  const ranks = all.data.findings.map((f) => ['critical', 'high', 'medium', 'low'].indexOf(f.severity));
  assert.deepEqual(ranks, [...ranks].sort((a, b) => a - b));

  const crit = await listFindings({ repo: REPO, severity: ['critical'], limit: 100 }, { store });
  assert.ok(crit.data.total > 0);
  assert.ok(crit.data.findings.every((f) => f.severity === 'critical'));
  assert.equal(crit.data.total, scan.findings.filter((f) => f.severity === 'critical').length);

  const sig = await listFindings({ repo: REPO, primitive: ['signature'], limit: 100 }, { store });
  assert.ok(sig.data.findings.length > 0 && sig.data.findings.every((f) => f.primitive === 'signature'));

  const anyPath = scan.findings[0].path;
  const dir = anyPath.split('/')[0];
  const byPath = await listFindings({ repo: REPO, path: dir.toUpperCase(), limit: 100 }, { store });
  assert.equal(byPath.data.total, scan.findings.filter((f) => f.path.toLowerCase().includes(dir.toLowerCase())).length);

  const hndl = await listFindings({ repo: REPO, hndl: true, limit: 100 }, { store });
  assert.equal(hndl.data.total, scan.summary.hndlCount);

  const none = await listFindings({ repo: REPO, path: 'does-not-exist/' }, { store });
  assert.equal(none.data.total, 0);
  assert.match(none.text, /^0 findings/);
});

test('listFindings clamps limit and reports truncation', async () => {
  const r = await listFindings({ repo: REPO, limit: 3 }, { store: storeWith() });
  assert.equal(r.data.returned, 3);
  assert.match(r.text, /showing the first 3/);
  const big = await listFindings({ repo: REPO, limit: 10_000 }, { store: storeWith() });
  assert.ok(big.data.returned <= 100);
});

test('explainFinding covers Shor, HNDL, replacement, FIPS refs and a before/after hint', async () => {
  const kex = scan.findings.find((f) => f.primitive === 'key-exchange' && f.hndl);
  const r = await explainFinding({ repo: REPO, findingId: kex.id }, { store: storeWith() });
  assert.equal(r.data.found, true);
  assert.match(r.text, /Shor's algorithm/);
  assert.match(r.text, /Harvest now, decrypt later: this protects confidentiality/);
  assert.match(r.text, /ML-KEM-768 \(FIPS 203\)/);
  assert.match(r.text, /\*\*Before:\*\*[\s\S]*\*\*After:\*\*/);
  assert.ok(r.data.explanation.references.includes('https://csrc.nist.gov/pubs/fips/203/final'));

  const sig = scan.findings.find((f) => f.primitive === 'signature' && f.threat === 'shor-broken');
  const s = await explainFinding({ repo: REPO, findingId: sig.id }, { store: storeWith() });
  assert.match(s.text, /Harvest now, decrypt later does not apply/);
  assert.match(s.text, /FIPS 204/);
});

test('explainFinding handles unknown or missing ids', async () => {
  const r = await explainFinding({ repo: REPO, findingId: 'nope' }, { store: storeWith() });
  assert.equal(r.data.found, false);
  assert.match(r.text, /No finding nope/);
  const m = await explainFinding({}, { store: storeWith() });
  assert.match(m.text, /Give a findingId/);
});

test('every scanner recommendation maps to a hint family, and every fixture finding explains cleanly', () => {
  for (const [id, rec] of Object.entries(RECS)) {
    assert.equal(hintFamily({ recommendation: { replaceWith: rec.replaceWith } }), id, id);
  }
  for (const f of scan.findings) {
    const e = explain(f);
    assert.ok(e.whyItBreaks.length > 20, f.ruleId);
    assert.ok(e.hint.before && e.hint.after, f.ruleId);
    assert.doesNotMatch(e.text, EM_DASH);
    assert.doesNotMatch(e.text, /undefined/);
  }
});

test('grover and classical threats get their own explanation', () => {
  const base = { id: 'x', path: 'a.js', line: 1, language: 'js', primitive: 'encryption', severity: 'low', context: 'production', confidence: 'high', effort: 'S', hndl: false };
  const g = explain({ ...base, algorithm: 'AES-128', threat: 'grover-weakened', recommendation: { ...RECS.aes128, effort: undefined } });
  assert.match(g.text, /Grover's algorithm/);
  assert.match(g.hint.after, /AES-256/);
  const c = explain({ ...base, primitive: 'hash', algorithm: 'MD5', threat: 'classically-weak', recommendation: { ...RECS.hash } });
  assert.match(c.text, /does not need a quantum computer/);
  assert.equal(c.hint.after, "crypto.createHash('sha256')");
});

test('migrationPlan rebuilds from the scan, filters by wave, prefers a stored plan', async () => {
  const r = await migrationPlan({ repo: REPO }, { store: storeWith() });
  const expected = buildMigrationPlan(scan.findings);
  assert.deepEqual(r.data.waves.map((w) => w.wave), expected.waves.map((w) => w.wave));
  assert.match(r.text, /Wave 1/);

  const w1 = await migrationPlan({ repo: REPO, wave: 1 }, { store: storeWith() });
  assert.deepEqual(w1.data.waves.map((w) => w.wave), [1]);
  assert.doesNotMatch(w1.text, /Wave 2/);

  const stored = { waves: [{ wave: 1, title: 'Wave 1: stored', rationale: 'from storage', items: [] }] };
  const s = await migrationPlan({ repo: REPO }, { store: storeWith({ [DEFAULT_KEYS.plan(REPO)]: stored }) });
  assert.match(s.text, /Wave 1: stored/);
  assert.match(s.text, /Nothing to migrate/);
});

test('checkSnippet scans in memory, never touches storage', async () => {
  const store = spyStore(memoryStore());
  const code = "const ecdh = crypto.createECDH('prime256v1');\nconst h = crypto.createHash('md5');";
  const r = await checkSnippet({ code, language: 'javascript' }, { store });
  assert.equal(store.reads.length, 0);
  assert.equal(r.data.stored, false);
  assert.equal(r.data.filename, 'snippet.js');
  assert.deepEqual(r.data.findings.map((f) => f.algorithm), ['ECDH P-256', 'MD5']);
  assert.match(r.text, /Line 1: ECDH P-256 key-exchange, critical, HNDL exposed/);
  assert.match(r.text, /not stored/);
});

test('checkSnippet: python, config names, PQ already present, clean code, limits', async () => {
  const py = await checkSnippet({ code: 'from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n', language: 'python' });
  assert.ok(py.data.findings.some((f) => /RSA/.test(f.algorithm)));

  const ng = await checkSnippet({ code: 'ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n', language: 'nginx' });
  assert.equal(ng.data.filename, 'nginx.conf');
  assert.ok(ng.data.findings.length > 0);

  const fn = await checkSnippet({ code: 'ssl_protocols TLSv1;\n', filename: '../../etc/nginx/nginx.conf' });
  assert.equal(fn.data.filename, 'nginx.conf');

  const pq = await checkSnippet({ code: 'ssl_ecdh_curve X25519MLKEM768:X25519;\nssl_protocols TLSv1.3;\n', language: 'nginx' });
  assert.equal(pq.data.findings.length, 0);
  assert.ok(pq.data.pqSignals.length > 0);
  assert.match(pq.text, /Post-quantum crypto already here/);

  const clean = await checkSnippet({ code: "const h = crypto.createHash('sha256');" });
  assert.match(clean.text, /No quantum-vulnerable or weak crypto found/);

  assert.match((await checkSnippet({ code: '   ' })).text, /Paste some code/);
  assert.equal((await checkSnippet({ code: 'x'.repeat(100 * 1024 + 1) })).data.tooLarge, true);
});

test('checkSnippet never echoes private key bodies', async () => {
  const { generateKeyPairSync } = await import('node:crypto');
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048, privateKeyEncoding: { type: 'pkcs8', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' } });
  const r = await checkSnippet({ code: privateKey, filename: 'server.key' });
  assert.ok(r.data.findings.length > 0);
  const body = privateKey.split('\n').slice(1, -2).join('');
  const out = JSON.stringify(r);
  for (let i = 0; i + 24 <= body.length; i += 24) assert.ok(!out.includes(body.slice(i, i + 24)));
});

test('tool schemas cover every tool and are valid MCP-style input schemas', () => {
  assert.deepEqual(Object.keys(TOOL_SCHEMAS).sort(), Object.keys(TOOLS).sort());
  for (const [name, t] of Object.entries(TOOL_SCHEMAS)) {
    assert.equal(t.inputSchema.type, 'object', name);
    assert.ok(t.description.length > 20, name);
    assert.doesNotMatch(t.description, EM_DASH);
    for (const req of t.inputSchema.required || []) assert.ok(req in t.inputSchema.properties, `${name}.${req}`);
  }
});

test('no em dashes in any tool output', async () => {
  const store = storeWith();
  const outs = await Promise.all([
    scanSummary({ repo: REPO }, { store }), listFindings({ repo: REPO }, { store }), migrationPlan({ repo: REPO }, { store }),
    checkSnippet({ code: "jwt.sign(p, k, { algorithm: 'RS256' })" }),
  ]);
  for (const o of outs) assert.doesNotMatch(o.text, EM_DASH);
});

test('checkSnippet falls back to sniffing when the file name is not recognised', async () => {
  const code = 'server {\n  listen 443 ssl;\n  ssl_ecdh_curve prime256v1:secp384r1;\n}\n';
  for (const filename of ['site.txt', 'f']) {
    const r = await checkSnippet({ code, filename });
    assert.equal(r.data.findings.length, 1, filename);
    assert.match(r.text, /not recognised, read as nginx\.conf/);
  }
  const clean = await checkSnippet({ code: 'const x = 1;', filename: 'a.ts' });
  assert.equal(clean.data.findings.length, 0);
});
