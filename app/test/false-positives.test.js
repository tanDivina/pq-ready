import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanFiles } from '../src/scanner/index.js';

// Each entry must produce zero findings. These are the shapes that trip naive regex scanners.
const NEGATIVES = [
  ['src/copy.js', "const title = 'Why RSA and ECDSA will not survive quantum computers';\nconst rsa = 1; const ecdsa = rsa + 1;\n"],
  ['src/ui.tsx', "export const Help = () => <p>We migrated from RSA-2048 and ECDH to ML-KEM.</p>;\n"],
  ['src/vars.js', 'const desc = "describe"; const md5sum = props.md5sum; const sha1Field = row.sha1;\n'],
  ['src/hmac.js', "import crypto from 'node:crypto';\nconst mac = crypto.createHmac('sha256', key).update(body).digest('hex');\nconst h = crypto.createHash('sha256');\n"],
  ['src/strong.js', "crypto.createCipheriv('aes-256-gcm', key, iv);\ncrypto.generateKeyPairSync('ml-kem-768');\n"],
  ['src/jwt.js', "jwt.sign(payload, secret, { algorithm: 'HS256' });\n"],
  ['src/cipher-names.js', "const ciphers = getCiphers();\nconst cipherList = tls.getCiphers().join(':');\n"],
  ['app/models.py', 'class RSAConfig:\n    """Holds RSA settings for the docs page."""\n    algorithm = "HS256"\n    digest = hashlib.sha256(b"x")\n'],
  ['app/strings.py', 'msg = "generate_private_key is called elsewhere"\n'],
  ['src/main/java/A.java', 'String label = "KeyPairGenerator RSA"; // explains things\nMessageDigest.getInstance("SHA-256");\nCipher.getInstance("AES/GCM/NoPadding");\n'],
  ['main.go', 'package main\nimport "crypto/sha256"\nfunc f() { sha256.Sum256(nil); _ = tls.VersionTLS13 }\n'],
  ['Program.cs', 'var p = SslProtocols.Tls12 | SslProtocols.Tls13;\nusing var sha = SHA256.Create();\n'],
  ['deploy/nginx.conf', 'server {\n  ssl_protocols TLSv1.2 TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768:X25519;\n  ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:!aNULL:!MD5:!RC4:!3DES;\n}\n'],
  ['deploy/apache.conf', 'SSLProtocol -all +TLSv1.2 +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:X25519\n'],
  ['openssl.cnf', '[system_default_sect]\nMinProtocol = TLSv1.2\nGroups = X25519MLKEM768:X25519\n'],
  ['k8s/rbac.yaml', 'kind: ClusterRole\nrules:\n  - apiGroups: [""]\ngroups:\n  - admins\ncurves: none\n'],
  ['k8s/cm.yaml', 'apiVersion: v1\nkind: ConfigMap\ndata:\n  algorithm: RSA\n'],
  ['infra/main.tf', 'resource "aws_lb_listener" "x" {\n  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09"\n}\nresource "aws_kms_key" "k" {\n  key_spec = "SYMMETRIC_DEFAULT"\n}\n'],
  ['README.md', '# Keys\n\nRun `ssh-keygen -t rsa` is what we used to do. Our RSA keys and ECDSA certificates and MD5 sums.\n'],
  ['notes.txt', 'rsa ecdsa ecdh md5 sha1 des rc4 TLSv1 are all mentioned here in prose.\n'],
  ['package.json', '{\n  "name": "x",\n  "description": "node-rsa replacement",\n  "keywords": ["rsa", "elliptic"],\n  "dependencies": { "express": "^5.0.0" }\n}\n'],
  ['requirements.txt', 'cryptography==44.0.0\nrsa-utils-unrelated==1.0\n'],
  ['src/comment-only.ts', "// TODO: ML-KEM later\n/* const k = 'X25519MLKEM768' */\nexport {};\n"],
  ['Cargo.toml', '[dependencies]\nring = "0.17"\nrustls = "0.23"\n'],
];

for (const [path, content] of NEGATIVES) {
  test(`no findings: ${path}`, () => {
    const r = scanFiles([{ path, content }]);
    assert.deepEqual(
      r.findings.map((f) => `${f.ruleId}@${f.line}: ${f.snippet}`),
      [],
    );
  });
}

test('PQ mentions in comments and docs do not count toward readiness', () => {
  const r = scanFiles([
    { path: 'src/comment-only.ts', content: "// TODO: ML-KEM-768 later\n/* X25519MLKEM768 */\n" },
    { path: 'docs/plan.md', content: 'We will adopt ML-DSA-65 and X25519MLKEM768.' },
  ]);
  assert.equal(r.pqSignals.length, 0);
});

test('commented-out vulnerable code is reported with low confidence and lower severity', () => {
  const r = scanFiles([{ path: 'src/a.js', content: "// const e = crypto.createECDH('prime256v1');\nconst e = crypto.createECDH('prime256v1');\n" }]);
  assert.equal(r.findings.length, 2);
  const [c, live] = r.findings;
  assert.equal(c.confidence, 'low');
  assert.equal(c.severity, 'high');
  assert.equal(live.confidence, 'high');
  assert.equal(live.severity, 'critical');
});
