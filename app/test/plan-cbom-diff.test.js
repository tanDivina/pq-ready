import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanFiles, buildMigrationPlan, toCBOM, diffFindings, readiness, WEIGHTS } from '../src/scanner/index.js';
import { loadRepo } from './helpers/load.js';

const scan = scanFiles(loadRepo('repo'), { repo: 'acme/platform', commit: 'abc123' });

test('migration plan: 3 waves, every finding planned exactly once', () => {
  const plan = buildMigrationPlan(scan.findings);
  assert.deepEqual(plan.waves.map((w) => w.wave), [1, 2, 3]);
  const ids = plan.waves.flatMap((w) => w.items.flatMap((i) => i.findingIds));
  assert.equal(ids.length, scan.findings.length);
  assert.equal(new Set(ids).size, scan.findings.length);
  for (const w of plan.waves) {
    assert.ok(w.title && w.rationale);
    for (const it of w.items) {
      assert.ok(['Highest', 'High', 'Medium', 'Low'].includes(it.priority));
      assert.ok(['S', 'M', 'L'].includes(it.effort));
      assert.ok(it.labels.includes('pq-ready') && it.labels.includes(`pq-wave-${w.wave}`));
      assert.match(it.key, /^pq-w[123]-[a-z0-9-]+$/);
      assert.ok(it.description.includes('**Locations'));
      assert.doesNotMatch(it.title + it.description, /\u2014/);
    }
  }
});

test('migration plan: wave assignment follows HNDL first', () => {
  const plan = buildMigrationPlan(scan.findings);
  const byId = new Map(scan.findings.map((f) => [f.id, f]));
  const w1 = plan.waves[0].items.flatMap((i) => i.findingIds).map((id) => byId.get(id));
  const w2 = plan.waves[1].items.flatMap((i) => i.findingIds).map((id) => byId.get(id));
  const w3 = plan.waves[2].items.flatMap((i) => i.findingIds).map((id) => byId.get(id));
  assert.ok(w1.every((f) => f.context === 'production'));
  assert.ok(scan.findings.filter((f) => f.hndl && f.context === 'production' && f.confidence !== 'low').every((f) => w1.includes(f)));
  assert.ok(w2.every((f) => !f.hndl && f.context === 'production'));
  assert.ok(w3.some((f) => f.primitive === 'hash'));
  assert.ok(w3.some((f) => f.context === 'test'));
  // one item per change per module, e.g. the gateway TLS config change
  const titles = plan.waves[0].items.map((i) => i.title);
  assert.ok(titles.includes('Enable hybrid X25519MLKEM768 and modern TLS in deploy'), titles.join('\n'));
  assert.ok(titles.some((t) => /^Move .* key exchange in services\/api-gateway to ML-KEM-768/.test(t)), titles.join('\n'));
});

test('migration plan keys are stable and the plan is deterministic', () => {
  const a = buildMigrationPlan(scan.findings);
  const b = buildMigrationPlan([...scan.findings].reverse());
  assert.deepEqual(a.waves.map((w) => w.items.map((i) => i.key)), b.waves.map((w) => w.items.map((i) => i.key)));
});

test('CBOM is CycloneDX 1.6 with cryptographic-asset components and occurrences', () => {
  const bom = toCBOM(scan.findings, { repo: 'acme/platform', commit: 'abc123', timestamp: '2026-12-10T00:00:00Z', pqSignals: scan.pqSignals });
  assert.equal(bom.bomFormat, 'CycloneDX');
  assert.equal(bom.specVersion, '1.6');
  assert.match(bom.serialNumber, /^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  assert.equal(bom.metadata.component.name, 'acme/platform');
  const assetTypes = new Set(bom.components.map((c) => c.cryptoProperties.assetType));
  for (const t of ['algorithm', 'protocol', 'certificate', 'related-crypto-material']) assert.ok(assetTypes.has(t), t);
  const occ = bom.components.flatMap((c) => c.evidence.occurrences);
  assert.equal(occ.length, scan.findings.length + scan.pqSignals.length);
  const PRIMS = new Set(['drbg', 'mac', 'block-cipher', 'stream-cipher', 'signature', 'hash', 'pke', 'xof', 'kdf', 'key-agree', 'kem', 'ae', 'combiner', 'other', 'unknown']);
  const FUNCS = new Set(['generate', 'keygen', 'encrypt', 'decrypt', 'digest', 'tag', 'keyderive', 'sign', 'verify', 'encapsulate', 'decapsulate', 'other', 'unknown']);
  for (const c of bom.components) {
    assert.equal(c.type, 'cryptographic-asset');
    assert.ok(c['bom-ref'] && c.name);
    const ap = c.cryptoProperties.algorithmProperties;
    if (ap) {
      assert.ok(PRIMS.has(ap.primitive), ap.primitive);
      assert.ok(ap.cryptoFunctions.every((f) => FUNCS.has(f)));
      if (ap.nistQuantumSecurityLevel !== undefined) assert.ok(ap.nistQuantumSecurityLevel >= 0 && ap.nistQuantumSecurityLevel <= 6);
    }
    const pp = c.cryptoProperties.protocolProperties;
    if (pp) assert.ok(['tls', 'ssh', 'ipsec', 'ike', 'sstp', 'wpa', 'other', 'unknown'].includes(pp.type));
    for (const o of c.evidence.occurrences) assert.ok(o.location && Number.isInteger(o.line));
  }
  const rsa = bom.components.find((c) => c.name === 'RSA-2048' && c.cryptoProperties.assetType === 'algorithm');
  assert.equal(rsa.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel, 0);
  assert.equal(rsa.cryptoProperties.algorithmProperties.classicalSecurityLevel, 112);
  // The hybrid TLS group carries ML-KEM-768 at NIST level 3. (mlkem768x25519-sha256 no longer
  // also yields a separate ML-KEM-768 signal: one algorithm per list entry.)
  const mlkem = bom.components.find((c) => c.name === 'X25519MLKEM768');
  assert.equal(mlkem.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel, 3);
  assert.equal(JSON.stringify(bom).includes('undefined'), false);
  // deterministic serial for the same input
  assert.equal(toCBOM(scan.findings, { repo: 'acme/platform', commit: 'abc123' }).serialNumber, bom.serialNumber);
});

test('diffFindings: moved lines are not new, new crypto is added, deleted crypto is removed', () => {
  const base = scanFiles([
    { path: 'src/a.js', content: "const e = crypto.createECDH('prime256v1');\nconst h = crypto.createHash('md5');\n" },
  ]).findings;
  const head = scanFiles([
    {
      path: 'src/a.js',
      content: "// moved down by a new header\n\nconst e = crypto.createECDH('prime256v1');\nconst k = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n",
    },
  ]).findings;
  const { added, removed } = diffFindings(base, head);
  assert.deepEqual(added.map((f) => f.ruleId), ['rsa-keygen']);
  assert.deepEqual(removed.map((f) => f.ruleId), ['weak-hash']);
});

test('diffFindings counts duplicates: a second identical line is added', () => {
  const one = scanFiles([{ path: 'a.js', content: "crypto.createECDH('prime256v1');\n" }]).findings;
  const two = scanFiles([{ path: 'a.js', content: "crypto.createECDH('prime256v1');\ncrypto.createECDH('prime256v1');\n" }]).findings;
  assert.equal(diffFindings(one, two).added.length, 1);
  assert.equal(diffFindings(one, two).removed.length, 0);
  assert.deepEqual(diffFindings(two, two), { added: [], removed: [] });
});

test('readiness score: formula, monotonic, PQ bonus bounded', () => {
  assert.equal(readiness([]).score, 100);
  const crit = (n) => Array.from({ length: n }, () => ({ severity: 'critical' }));
  // 50 / (50 + 8) * 100 = 86.2
  assert.equal(readiness(crit(1)).score, 86);
  assert.ok(readiness(crit(5)).score < readiness(crit(1)).score);
  assert.equal(readiness(crit(1)).risk, WEIGHTS.critical);
  const pq = [
    { algorithm: 'ML-KEM-768', context: 'production' },
    { algorithm: 'ML-DSA-65', context: 'production' },
    { algorithm: 'ML-DSA-65 (AWS KMS)', context: 'production' }, // same family, not double counted
    { algorithm: 'X25519MLKEM768', context: 'test' }, // tests do not count
  ];
  const r = readiness(crit(5), pq);
  assert.equal(r.bonus, 0.1);
  assert.ok(r.score > readiness(crit(5)).score);
  assert.ok(readiness(crit(5), Array.from({ length: 20 }, (_, i) => ({ algorithm: `PQ-${i}`, context: 'production' }))).bonus <= 0.15);
});

test('performance: 2,000 files scan well under 3 seconds', () => {
  const tpl = loadRepo('repo').filter((f) => !f.path.endsWith('.crt'));
  const files = [];
  for (let i = 0; files.length < 2000; i++) {
    const t = tpl[i % tpl.length];
    // pad with realistic non-crypto code so files are not trivially small
    files.push({ path: `pkg${i}/${t.path}`, content: t.content + '\n' + 'function noop(a, b) { return a + b; }\n'.repeat(60) });
  }
  const t0 = performance.now();
  const r = scanFiles(files);
  const ms = performance.now() - t0;
  assert.equal(r.scannedFiles, 2000);
  assert.ok(ms < 3000, `took ${ms.toFixed(0)} ms`);
  console.log(`# perf: 2000 files, ${r.findings.length} findings in ${ms.toFixed(0)} ms`);
});
