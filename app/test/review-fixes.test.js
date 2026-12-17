// Regression tests for the Dec 10 2026 review findings. Each test reproduces the reported input.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanFiles, diffFindings, toCBOM } from '../src/scanner/index.js';
import { analyzeCipherList } from '../src/scanner/rules.js';
import { blockCommentRanges, inRanges } from '../src/scanner/util.js';
import { explain, hintFor } from '../src/rovo/explain.js';
import { scanSummary, checkSnippet, memoryStore, DEFAULT_KEYS } from '../src/rovo/index.js';

// Minimal DER writer, enough for a PKCS#8 PrivateKeyInfo with a given algorithm OID.
const len = (n) => (n < 128 ? [n] : n < 256 ? [0x81, n] : [0x82, n >> 8, n & 255]);
const tlv = (t, b) => [t, ...len(b.length), ...b];
function oid(s) {
  const p = s.split('.').map(Number);
  const out = [40 * p[0] + p[1]];
  for (const v of p.slice(2)) {
    const st = [v & 127];
    for (let x = v >> 7; x; x >>= 7) st.unshift((x & 127) | 128);
    out.push(...st);
  }
  return tlv(6, out);
}
function pkcs8Pem(algOid) {
  // The key bytes are filler, not a real key.
  const der = tlv(0x30, [...tlv(2, [0]), ...tlv(0x30, oid(algOid)), ...tlv(4, new Array(34).fill(7))]);
  return `-----BEGIN PRIVATE KEY-----\n${Buffer.from(der).toString('base64').match(/.{1,64}/g).join('\n')}\n-----END PRIVATE KEY-----\n`;
}
const one = (path, content) => scanFiles([{ path, content }]);

test('committed ML-DSA-65 private key: leaked secret, not Shor-broken, no PQ bonus', () => {
  const r = one('keys/agent.pem', pkcs8Pem('2.16.840.1.101.3.4.3.18'));
  assert.equal(r.findings.length, 1);
  const f = r.findings[0];
  assert.equal(f.ruleId, 'pem-private-key');
  assert.equal(f.algorithm, 'ML-DSA-65');
  assert.equal(f.primitive, 'key-material');
  assert.equal(f.threat, 'classically-weak');
  assert.equal(f.severity, 'critical');
  assert.deepEqual(r.pqSignals, []);
  assert.equal(r.summary.scoreDetails.pqBonus, 0);
  const e = explain(f);
  assert.doesNotMatch(e.whyItBreaks, /Shor's algorithm, run on/);
  assert.match(e.whyItBreaks, /private key sits in the repository/);
});

test('RSA usage is not promoted to encryption by unrelated symmetric code', () => {
  const py = `from cryptography.hazmat.primitives.asymmetric import rsa
key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
${'# filler\n'.repeat(120)}from cryptography.fernet import Fernet
def seal(k, d):
    return Fernet(k).encrypt(d)
`;
  const f = one('app/sign.py', py).findings.find((x) => x.ruleId === 'rsa-keygen');
  assert.equal(f.primitive, 'signature');
  assert.equal(f.hndl, false);
  assert.equal(f.severity, 'high');
});

test('EC keygen is not turned into ECDH by a PBKDF2 deriveKey elsewhere in the file', () => {
  const js = `const { generateKeyPairSync } = require('crypto');
const kp = generateKeyPairSync('ec', { namedCurve: 'P-256' });
async function pw(p) { return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']); }
`;
  const f = one('src/a.js', js).findings[0];
  assert.equal(f.algorithm, 'ECDSA P-256');
  assert.equal(f.primitive, 'signature');
});

test('RSA encryption right next to the key still counts', () => {
  const py = `key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ct = key.public_key().encrypt(msg, padding.PKCS1v15())
`;
  const f = one('app/wrap.py', py).findings.find((x) => x.ruleId === 'rsa-keygen');
  assert.equal(f.primitive, 'encryption');
});

test('OpenSSL aliases like AESGCM are not static RSA key transport', () => {
  const conf = 'server {\n  ssl_protocols TLSv1.2 TLSv1.3;\n  ssl_ciphers AESGCM:!aNULL;\n  ssl_ecdh_curve X25519MLKEM768:X25519;\n}\n';
  const r = one('nginx.conf', conf);
  assert.deepEqual(r.findings, []);
  assert.ok(r.pqSignals.some((s) => s.algorithm === 'X25519MLKEM768'));
  for (const alias of ['AES', 'AES256', 'AESGCM', 'CAMELLIA', 'HIGH']) assert.deepEqual(analyzeCipherList(alias), [], alias);
  for (const suite of ['AES256-SHA', 'AES128-GCM-SHA256', 'TLS_RSA_WITH_AES_128_CBC_SHA', 'kRSA', 'CAMELLIA256-SHA'])
    assert.ok(analyzeCipherList(`ECDHE-RSA-AES128-GCM-SHA256:${suite}`).some((x) => x.ruleId === 'tls-static-rsa-kex'), suite);
});

test('sshd: removing PQ kex gives no PQ signals and no bonus', () => {
  const r = one('deploy/sshd_config', 'KexAlgorithms -mlkem768x25519-sha256,sntrup761x25519-sha512\n');
  assert.deepEqual(r.pqSignals, []);
  assert.equal(r.summary.scoreDetails.pqBonus, 0);
});

test('a group list that removes the hybrid group is classical', () => {
  const r = one('nginx.conf', 'server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519:-X25519MLKEM768;\n}\n');
  assert.ok(r.findings.some((f) => f.ruleId === 'tls-classical-kex'));
  assert.deepEqual(r.pqSignals, []);
});

test('sshd: one PQ kex line is one family, and ML-KEM-768 does not fire inside mlkem768x25519', () => {
  const r = one('deploy/sshd_config', 'KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256\n');
  assert.deepEqual(r.findings, []);
  assert.deepEqual(r.pqSignals.map((s) => s.algorithm).sort(), ['mlkem768x25519-sha256', 'sntrup761x25519-sha512']);
  assert.equal(r.summary.scoreDetails.pqBonus, 0.05);
});

test("sshd: '+' and '^' keep the default list, so they are not classical-only", () => {
  assert.deepEqual(one('deploy/sshd_config', 'KexAlgorithms +diffie-hellman-group14-sha256\n').findings, []);
  assert.deepEqual(one('deploy/sshd_config', 'KexAlgorithms ^diffie-hellman-group14-sha256\n').findings, []);
  const weak = one('deploy/sshd_config', 'KexAlgorithms +diffie-hellman-group1-sha1\n').findings;
  assert.deepEqual(weak.map((f) => f.ruleId), ['ssh-weak-kex']);
  // a plain list without PQ is still classical-only
  assert.ok(one('deploy/sshd_config', 'KexAlgorithms curve25519-sha256\n').findings.some((f) => f.ruleId === 'ssh-classical-kex'));
});

test('match cap is reported instead of silently dropping findings', () => {
  const content = Array.from({ length: 700 }, (_, i) => `crypto.publicEncrypt(key${i}, buf);`).join('\n');
  const r = one('src/big.js', content);
  assert.equal(r.findings.length, 500);
  assert.deepEqual(r.meta.truncated, [{ path: 'src/big.js', rule: 'rsa-encrypt', cap: 500 }]);
});

test('nginx without ssl_ecdh_curve: version-dependent, medium at most, low confidence', () => {
  const f = one('nginx.conf', 'server {\n  ssl_protocols TLSv1.2 TLSv1.3;\n}\n').findings[0];
  assert.equal(f.ruleId, 'tls-default-groups');
  assert.equal(f.severity, 'medium');
  assert.equal(f.confidence, 'low');
  assert.match(f.algorithm, /OpenSSL 3\.5/);
  assert.match(hintFor(f).after, /X25519MLKEM768/);
});

test('diff: a renamed file does not report its findings as added and removed', () => {
  const a = one('src/old.js', 'crypto.publicEncrypt(key, buf);\n').findings;
  const b = one('src/new.js', 'crypto.publicEncrypt(key, buf);\n').findings;
  assert.deepEqual(diffFindings(a, b), { added: [], removed: [] });
  // a real addition next to the move is still reported
  const c = one('src/new.js', "crypto.publicEncrypt(key, buf);\nconst e = crypto.createECDH('prime256v1');\n").findings;
  const d = diffFindings(a, c);
  assert.equal(d.added.length, 1);
  assert.equal(d.added[0].ruleId, 'ecdh-keyexchange');
  assert.deepEqual(d.removed, []);
});

test('block comments drop matches to low confidence; strings with /* do not open a comment', () => {
  const r = one('src/c.js', '/*\n example: crypto.publicEncrypt(key, buf)\n*/\nconst x = 1;\n');
  assert.equal(r.findings[0].confidence, 'low');
  assert.notEqual(r.findings[0].severity, 'critical');
  const glob = one('src/g.js', "const g = 'src/**/*.js';\ncrypto.publicEncrypt(key, buf);\n").findings[0];
  assert.equal(glob.confidence, 'high');
  assert.equal(glob.severity, 'critical');
  const py = one('app/d.py', '"""\nExample: hashlib.md5(data)\n"""\nx = 1\n').findings[0];
  assert.equal(py.confidence, 'low');
  const ranges = blockCommentRanges('a /* b */ c', 'js');
  assert.ok(inRanges(ranges, 4) && !inRanges(ranges, 10));
});

test('a DER certificate is a certificate, not a committed private key', () => {
  const r = scanFiles([{ path: 'certs/ca.der', content: null }, { path: 'android/release.jks', content: null }]);
  const cert = r.findings.find((f) => f.path === 'certs/ca.der');
  assert.equal(cert.ruleId, 'certificate-file');
  assert.equal(cert.primitive, 'certificate');
  assert.equal(r.findings.find((f) => f.path === 'android/release.jks').ruleId, 'keystore-file');
  const bom = toCBOM(r.findings, { repo: 'x' });
  const c = bom.components.find((x) => x.cryptoProperties.assetType === 'certificate');
  assert.equal(c.cryptoProperties.certificateProperties.certificateExtension, 'der');
});

test('scanSummary states the score formula the way it is computed', async () => {
  const scan = one('keys/edge.go', 'package edge\nimport "crypto/tls"\nvar c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}\nfunc k() { rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, msg, nil) }\n');
  const store = memoryStore({ [DEFAULT_KEYS.index]: ['r'], [DEFAULT_KEYS.latest('r')]: scan });
  const r = await scanSummary({}, { store });
  const d = scan.summary.scoreDetails;
  assert.ok(d.pqBonus > 0);
  assert.match(r.text, new RegExp(`Score = base ${d.base} \\+ \\(100 - ${d.base}\\) x PQ bonus ${d.pqBonus} = ${scan.summary.readinessScore}`));
  assert.equal(Math.round(d.base + (100 - d.base) * d.pqBonus), scan.summary.readinessScore);
});

test('scanSummary says when the match cap truncated a file', async () => {
  const scan = one('src/big.js', Array.from({ length: 600 }, () => 'crypto.publicEncrypt(k, b);').join('\n'));
  const store = memoryStore({ [DEFAULT_KEYS.index]: ['r'], [DEFAULT_KEYS.latest('r')]: scan });
  assert.match((await scanSummary({ repo: 'r' }, { store })).text, /Incomplete: 1 rule hit the per-file match cap \(src\/big\.js\)/);
});

test('non-JS hints never get a JavaScript snippet', () => {
  const f = one('src/X.cs', 'using var ecdh = ECDiffieHellman.Create();\n').findings[0];
  assert.equal(f.primitive, 'key-exchange');
  assert.doesNotMatch(hintFor(f).after, /@noble|import \{/);
  assert.match(hintFor(f).after, /ML-KEM-768/);
});

test('checkSnippet without a language guesses it instead of reading everything as JavaScript', async () => {
  const r = await checkSnippet({ code: 'import hashlib\nfrom Crypto.PublicKey import RSA\nh = hashlib.md5(b"x")\nk = RSA.generate(1024)\n' });
  assert.ok(r.data.languageGuessed);
  assert.ok(r.data.parsers.includes('snippet.py'));
  assert.deepEqual(r.data.findings.map((f) => f.algorithm).sort(), ['MD5', 'RSA-1024']);
  const d = await checkSnippet({ code: 'FROM alpine\nRUN openssl genrsa -out k.pem 2048\n', language: 'dockerfile' });
  assert.equal(d.data.filename, 'Dockerfile');
  assert.ok(d.data.findings.some((f) => f.algorithm === 'RSA-2048'));
  const none = await checkSnippet({ code: 'x = 1' });
  assert.match(none.text, /set language or filename/);
});
