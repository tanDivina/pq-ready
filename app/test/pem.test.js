import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, generateKeyPairSync as gen, createPublicKey } from 'node:crypto';
import { scanFiles } from '../src/scanner/index.js';
import { identifyPem } from '../src/scanner/pem.js';

// Keys are generated at test time so no private key is ever committed to the repo.
function pemBody(pem) {
  const m = /-----BEGIN ([A-Z0-9 .]+)-----([\s\S]*?)-----END/.exec(pem);
  return [m[1], m[2]];
}

const cases = [
  ['RSA-2048 PKCS#1', () => gen('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs1', format: 'pem' }), 'RSA-2048', 'private-key'],
  ['RSA-3072 PKCS#8', () => gen('rsa', { modulusLength: 3072 }).privateKey.export({ type: 'pkcs8', format: 'pem' }), 'RSA-3072', 'private-key'],
  ['RSA-4096 SPKI', () => gen('rsa', { modulusLength: 4096 }).publicKey.export({ type: 'spki', format: 'pem' }), 'RSA-4096', 'public-key'],
  ['RSA PKCS#1 public', () => gen('rsa', { modulusLength: 2048 }).publicKey.export({ type: 'pkcs1', format: 'pem' }), 'RSA-2048', 'public-key'],
  ['EC P-256 SEC1', () => gen('ec', { namedCurve: 'prime256v1' }).privateKey.export({ type: 'sec1', format: 'pem' }), 'EC P-256', 'private-key'],
  ['EC P-384 PKCS#8', () => gen('ec', { namedCurve: 'secp384r1' }).privateKey.export({ type: 'pkcs8', format: 'pem' }), 'EC P-384', 'private-key'],
  ['EC P-521 SPKI', () => gen('ec', { namedCurve: 'secp521r1' }).publicKey.export({ type: 'spki', format: 'pem' }), 'EC P-521', 'public-key'],
  ['Ed25519', () => gen('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }), 'Ed25519', 'private-key'],
  ['X25519', () => gen('x25519').privateKey.export({ type: 'pkcs8', format: 'pem' }), 'X25519', 'private-key'],
  ['DSA', () => gen('dsa', { modulusLength: 2048, divisorLength: 256 }).privateKey.export({ type: 'pkcs8', format: 'pem' }), 'DSA', 'private-key'],
  ['encrypted PKCS#8', () => gen('ec', { namedCurve: 'prime256v1' }).privateKey.export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'test-only' }), 'encrypted private key (algorithm hidden)', 'private-key'],
];

for (const [name, make, label, kind] of cases) {
  test(`identifyPem: ${name}`, () => {
    const [type, body] = pemBody(make());
    const info = identifyPem(type, body);
    assert.equal(info.label, label);
    assert.equal(info.kind, kind);
  });
}

test('committed private key in production is critical and the body is never echoed', () => {
  const pem = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs1', format: 'pem' });
  const body = pemBody(pem)[1].replace(/\s+/g, '');
  const r = scanFiles([{ path: 'config/server.key', content: pem }]);
  assert.equal(r.findings.length, 1);
  const f = r.findings[0];
  assert.equal(f.ruleId, 'pem-private-key');
  assert.equal(f.algorithm, 'RSA-2048');
  assert.equal(f.severity, 'critical');
  assert.equal(f.snippet, '-----BEGIN RSA PRIVATE KEY----- [key body redacted]');
  const json = JSON.stringify(r);
  for (let i = 0; i + 24 <= body.length; i += 24) assert.ok(!json.includes(body.slice(i, i + 24)), 'key material leaked');
});

test('PEM embedded in a JS string literal with escaped newlines is identified', () => {
  const pem = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey.export({ type: 'pkcs8', format: 'pem' });
  const js = `const KEY = "${pem.trim().replace(/\n/g, '\\n')}";\nmodule.exports = KEY;\n`;
  const r = scanFiles([{ path: 'src/key.js', content: js }]);
  const f = r.findings.find((x) => x.ruleId === 'pem-private-key');
  assert.ok(f);
  assert.equal(f.algorithm, 'EC P-256');
  assert.ok(!f.snippet.includes('MI'), 'no base64 in snippet');
  // base64 inside the PEM must not trigger code rules
  assert.equal(r.findings.length, 1);
});

test('test-fixture private keys are not escalated to critical', () => {
  const pem = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs8', format: 'pem' });
  const r = scanFiles([{ path: 'test/fixtures/server.key', content: pem }]);
  assert.equal(r.findings[0].context, 'test');
  assert.equal(r.findings[0].severity, 'low');
});

function sshString(buf) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(buf.length);
  return Buffer.concat([len, buf]);
}

test('OpenSSH private key type is read from the public section only', () => {
  // Synthetic openssh-key-v1 container: header + public key blob + zeroed private section.
  const pub = Buffer.concat([sshString(Buffer.from('ssh-ed25519')), sshString(Buffer.alloc(32, 1))]);
  const blob = Buffer.concat([
    Buffer.from('openssh-key-v1\0', 'latin1'),
    sshString(Buffer.from('none')),
    sshString(Buffer.from('none')),
    sshString(Buffer.alloc(0)),
    Buffer.from([0, 0, 0, 1]),
    sshString(pub),
    sshString(Buffer.alloc(64)),
  ]);
  const pem = `-----BEGIN OPENSSH PRIVATE KEY-----\n${blob.toString('base64').match(/.{1,70}/g).join('\n')}\n-----END OPENSSH PRIVATE KEY-----\n`;
  const r = scanFiles([{ path: 'deploy/id_ed25519', content: pem }]);
  assert.equal(r.findings.length, 1);
  assert.equal(r.findings[0].algorithm, 'Ed25519 (SSH)');
  assert.equal(r.findings[0].primitive, 'key-material');
});

test('SPKI public key from a KeyObject round trip', () => {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
  const pem = createPublicKey(privateKey).export({ type: 'spki', format: 'pem' });
  const r = scanFiles([{ path: 'keys/partner.pub.pem', content: pem }]);
  assert.equal(r.findings[0].ruleId, 'pem-public-key');
  assert.equal(r.findings[0].algorithm, 'EC P-384');
});
