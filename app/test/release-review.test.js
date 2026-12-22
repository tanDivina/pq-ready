// Regressions found in the review before rules 2026.12.21 shipped.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { scanFiles } from '../src/scanner/index.js';
import { evaluateFiles } from '../src/forge/pr-guard.js';

const scan = (path, content) => scanFiles([{ path, content }]).findings;
const pem = crypto.generateKeyPairSync('ed25519', {
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' },
}).privateKey.trim().split('\n');
const pieces = pem[1].match(/.{1,32}/g);

test('a private key split into short string pieces is reported', () => {
  const plus = `const k = "${pem[0]}\\n" +\n${pieces.map((p) => `  "${p}" +\n`).join('')}  "\\n${pem[2]}";\n`;
  const append = `k = "${pem[0]}\\n"\n${pieces.map((p) => `k += "${p}"\n`).join('')}k += "${pem[2]}"\n`;
  assert.deepEqual(scan('src/a.js', plus).map((f) => f.ruleId), ['pem-private-key']);
  assert.deepEqual(scan('app/a.py', append).map((f) => f.ruleId), ['pem-private-key']);
});

test('BEGIN and END strings without key data are still not a finding', () => {
  assert.equal(scan('src/a.js', 'const h = "-----BEGIN PRIVATE KEY-----";\nconst f = "-----END PRIVATE KEY-----";\n').length, 0);
});

test('key pieces never show in a snippet', () => {
  const line = `sign("${pem[0]}" + ${pieces.map((p) => `"${p}"`).join(' + ')} + "${pem[2]}", 'RS256')\n`;
  const found = scan('src/a.js', line);
  assert.ok(found.length);
  for (const f of found) assert.ok(!pieces.some((p) => p.length > 7 && f.snippet.includes(p)), f.ruleId);
});

test('removing or reordering SSH key exchange names does not block a pull request', () => {
  const list = (names) => `const kex = [\n${names.map((n) => `  '${n}',\n`).join('')}];\n`;
  const [a, b, c] = ['diffie-hellman-group14-sha256', 'curve25519-sha256', 'diffie-hellman-group16-sha512'];
  for (const head of [[b, c], [c, b, a]]) {
    const r = evaluateFiles([{ path: 'src/a.js', content: list([a, b, c]) }], [{ path: 'src/a.js', content: list(head) }]);
    assert.notEqual(r.verdict, 'block');
  }
});

test('a bare algorithm name does not hide the stronger import finding', () => {
  const lib = "import { ed25519 } from '@noble/curves/ed25519.js';\nexport const s = (m, k) => ed25519.sign(m, k);\n";
  const top = (src) => scan('src/a.js', src).map((f) => f.severity);
  assert.ok(top(lib).includes('high'));
  assert.ok(top(`${lib}header.alg = f('EdDSA');\n`).includes('high'));
});

test('hostile repeats finish quickly', () => {
  const rep = (s) => s.repeat(Math.ceil(200000 / s.length));
  const start = performance.now();
  scan('a.go', `package a\nimport "crypto"\nvar x = crypto.MD5\n${rep(`${'Sign'.repeat(500)}\n`)}`);
  scan('A.java', `// TLSv1\n${rep(`${'setProtocols('.repeat(100)}\n`)}`);
  scan('a.py', `import hashlib\nx = md5()\n${rep('from a import (\n')}`);
  assert.ok(performance.now() - start < 5000);
});
