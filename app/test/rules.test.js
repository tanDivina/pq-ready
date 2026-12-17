import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanFiles } from '../src/scanner/index.js';
import { loadRepo, byKey } from './helpers/load.js';

const result = scanFiles(loadRepo('repo'), { repo: 'acme/platform', commit: 'abc123' });
const found = byKey(result.findings);

// [path:line:ruleId, algorithm, primitive, severity]
const EXPECTED = [
  // JavaScript / TypeScript
  ['services/api-gateway/src/keys.js:6:ecdh-keyexchange', 'ECDH P-256', 'key-exchange', 'critical'],
  ['services/api-gateway/src/keys.js:12:rsa-keygen', 'RSA-2048', 'encryption', 'critical'],
  ['services/api-gateway/src/keys.js:19:rsa-encrypt', 'RSA', 'encryption', 'critical'],
  ['services/api-gateway/src/keys.js:23:jwt-asymmetric', 'RSA (JWT RS256)', 'signature', 'high'],
  ['services/api-gateway/src/keys.js:27:weak-hash', 'SHA-1', 'hash', 'medium'],
  ['services/api-gateway/src/keys.js:31:weak-cipher', '3DES', 'encryption', 'high'],
  ['services/api-gateway/src/server.ts:10:tls-legacy-protocol', 'TLSv1', 'protocol', 'high'],
  ['services/api-gateway/src/server.ts:11:tls-classical-kex', 'ECDH (P-256, P-384)', 'key-exchange', 'critical'],
  ['services/api-gateway/src/server.ts:16:ecdsa-sign', 'ECDSA P-384', 'signature', 'high'],
  ['services/api-gateway/src/server.ts:21:rsa-encrypt', 'RSA-3072', 'encryption', 'critical'],
  // Python
  ['services/billing/app/crypto_utils.py:10:rsa-keygen', 'RSA-4096', 'encryption', 'critical'],
  ['services/billing/app/crypto_utils.py:11:ecdsa-keygen', 'ECDSA P-384', 'signature', 'high'],
  ['services/billing/app/crypto_utils.py:16:rsa-encrypt', 'RSA', 'encryption', 'critical'],
  ['services/billing/app/crypto_utils.py:20:ecdh-keygen', 'X25519', 'key-exchange', 'critical'],
  ['services/billing/app/crypto_utils.py:24:weak-hash', 'MD5', 'hash', 'low'], // usedforsecurity=False
  ['services/billing/app/crypto_utils.py:28:weak-hash', 'SHA-1', 'hash', 'medium'],
  ['services/billing/app/crypto_utils.py:32:weak-cipher', '3DES', 'encryption', 'high'],
  ['services/billing/app/crypto_utils.py:36:ecb-mode', 'AES-ECB', 'encryption', 'high'],
  ['services/billing/app/crypto_utils.py:41:jwt-asymmetric', 'ECDSA P-256 (JWT ES256)', 'signature', 'high'],
  ['services/billing/requirements.txt:2:legacy-crypto-dependency', 'RSA via rsa', 'signature', 'high'],
  ['services/billing/requirements.txt:3:legacy-crypto-dependency', 'unmaintained (PyCrypto) via pycrypto', 'encryption', 'high'],
  // Java
  ['services/auth/src/main/java/com/acme/auth/KeyService.java:11:rsa-keygen', 'RSA-2048', 'encryption', 'critical'],
  ['services/auth/src/main/java/com/acme/auth/KeyService.java:17:ecdh-keygen', 'ECDH P-256', 'key-exchange', 'critical'],
  ['services/auth/src/main/java/com/acme/auth/KeyService.java:23:ecdsa-sign', 'ECDSA (SHA256withECDSA)', 'signature', 'high'],
  ['services/auth/src/main/java/com/acme/auth/KeyService.java:30:rsa-sign', 'RSA (SHA1withRSA)', 'signature', 'high'],
  ['services/auth/src/main/java/com/acme/auth/KeyService.java:30:weak-hash', 'SHA-1', 'hash', 'medium'],
  ['services/auth/src/main/java/com/acme/auth/KeyService.java:36:jca-keyagreement', 'ECDH', 'key-exchange', 'critical'],
  ['services/auth/src/main/java/com/acme/auth/KeyService.java:43:rsa-encrypt', 'RSA', 'encryption', 'critical'],
  ['services/auth/src/main/java/com/acme/auth/KeyService.java:47:ecb-mode', 'AES-ECB', 'encryption', 'high'],
  ['services/auth/src/main/java/com/acme/auth/KeyService.java:55:weak-hash', 'MD5', 'hash', 'medium'],
  ['services/auth/src/main/java/com/acme/auth/KeyService.java:59:tls-legacy-protocol', 'TLSv1.1', 'protocol', 'high'],
  // Go
  ['cmd/relay/main.go:15:rsa-keygen', 'RSA-3072', 'encryption', 'critical'],
  ['cmd/relay/main.go:16:ecdsa-keygen', 'ECDSA P-256', 'signature', 'high'],
  ['cmd/relay/main.go:17:ecdh-keyexchange', 'X25519', 'key-exchange', 'critical'],
  ['cmd/relay/main.go:18:weak-hash', 'MD5', 'hash', 'medium'],
  ['cmd/relay/main.go:19:rsa-encrypt', 'RSA', 'encryption', 'critical'],
  ['cmd/relay/main.go:21:tls-legacy-protocol', 'TLSv1', 'protocol', 'high'],
  ['cmd/relay/main.go:22:tls-classical-kex', 'ECDH (CurveP256, X25519)', 'key-exchange', 'critical'],
  ['cmd/relay/main.go:23:tls-static-rsa-kex', 'RSA key transport', 'key-exchange', 'critical'],
  // C#, Ruby, PHP, Rust, C, Swift
  ['dotnet/Crypto/Keys.cs:5:rsa-keygen', 'RSA-2048', 'signature', 'high'],
  ['dotnet/Crypto/Keys.cs:6:ecdsa-keygen', 'ECDSA P-256', 'signature', 'high'],
  ['dotnet/Crypto/Keys.cs:7:ecdh-keyexchange', 'ECDH', 'key-exchange', 'critical'],
  ['dotnet/Crypto/Keys.cs:8:weak-hash', 'SHA-1', 'hash', 'medium'],
  ['dotnet/Crypto/Keys.cs:9:tls-legacy-protocol', 'TLSv1.1', 'protocol', 'high'],
  ['ruby/lib/keys.rb:3:rsa-keygen', 'RSA-2048', 'signature', 'high'],
  ['ruby/lib/keys.rb:4:ecdsa-keygen', 'ECDSA P-256', 'signature', 'high'],
  ['ruby/lib/keys.rb:5:weak-hash', 'MD5', 'hash', 'medium'],
  ['ruby/lib/keys.rb:6:jwt-asymmetric', 'RSA (JWT RS256)', 'signature', 'high'],
  ['php/src/keys.php:2:rsa-keygen', 'RSA-2048', 'encryption', 'critical'],
  ['php/src/keys.php:3:rsa-encrypt', 'RSA', 'encryption', 'critical'],
  ['php/src/keys.php:4:weak-hash', 'MD5', 'hash', 'medium'],
  ['php/src/keys.php:5:aes-128', 'AES-128', 'encryption', 'low'],
  ['rust/src/lib.rs:2:ecdsa-sign', 'ECDSA P-256', 'signature', 'high'],
  ['rust/src/lib.rs:3:ecdh-keyexchange', 'X25519', 'key-exchange', 'critical'],
  ['rust/src/lib.rs:7:rsa-keygen', 'RSA-2048', 'signature', 'high'],
  ['rust/Cargo.toml:5:legacy-crypto-dependency', 'RSA via rsa', 'signature', 'high'],
  ['native/src/tls_ctx.c:6:tls-classical-kex', 'ECDH (P-256, X25519)', 'key-exchange', 'critical'],
  ['native/src/tls_ctx.c:7:rsa-keygen', 'RSA-2048', 'signature', 'high'],
  ['native/src/tls_ctx.c:8:weak-hash', 'SHA-1', 'hash', 'medium'],
  ['native/src/tls_ctx.c:9:ecb-mode', 'AES-ECB', 'encryption', 'high'],
  ['ios/Sources/Keys.swift:4:ecdsa-sign', 'ECDSA P-256', 'signature', 'high'],
  ['ios/Sources/Keys.swift:5:ecdh-keyexchange', 'X25519', 'key-exchange', 'critical'],
  ['ios/Sources/Keys.swift:6:weak-hash', 'MD5', 'hash', 'medium'],
  // Config, IaC, SSH, shell
  ['deploy/nginx/nginx.conf:6:tls-legacy-protocol', 'TLSv1, TLSv1.1', 'protocol', 'high'],
  ['deploy/nginx/nginx.conf:7:tls-static-rsa-kex', 'RSA key transport', 'key-exchange', 'critical'],
  ['deploy/nginx/nginx.conf:7:tls-weak-cipher', 'DES-CBC3-SHA', 'protocol', 'high'],
  ['deploy/nginx/nginx.conf:8:tls-classical-kex', 'ECDH (prime256v1, secp384r1)', 'key-exchange', 'critical'],
  ['deploy/nginx/apache-ssl.conf:3:tls-legacy-protocol', 'TLSv1.1', 'protocol', 'high'],
  ['deploy/nginx/apache-ssl.conf:3:tls-default-groups', 'TLS groups not set (PQ hybrid only with OpenSSL 3.5+)', 'key-exchange', 'medium'],
  ['deploy/nginx/dhparam.pem:1:dh-params', 'DH-2048', 'key-exchange', 'critical'],
  ['deploy/ssh/sshd_config:4:ssh-classical-kex', 'ECDH/DH (curve25519-sha256, diffie-hellman-group14-sha1)', 'key-exchange', 'critical'],
  ['deploy/ssh/sshd_config:4:ssh-weak-kex', 'DH with SHA-1', 'key-exchange', 'high'],
  ['deploy/ssh/sshd_config:5:ssh-legacy-hostkey', 'RSA with SHA-1 (ssh-rsa)', 'signature', 'high'],
  ['deploy/ssh/sshd_config:2:ssh-host-key', 'RSA (SSH)', 'signature', 'high'],
  ['deploy/ssh/authorized_keys:1:ssh-public-key', 'RSA (SSH)', 'key-material', 'high'],
  ['deploy/ssh/authorized_keys:2:ssh-public-key', 'ECDSA P-256', 'key-material', 'high'],
  ['infra/terraform/main.tf:4:kms-classical-key', 'ECDSA P-256', 'signature', 'high'],
  ['infra/terraform/main.tf:9:kms-classical-key', 'RSA-3072', 'encryption', 'critical'],
  ['infra/terraform/main.tf:20:tls-classical-kex', 'ECDHE only (ELBSecurityPolicy-2016-08)', 'key-exchange', 'critical'],
  ['infra/terraform/main.tf:20:tls-legacy-protocol', 'TLSv1 allowed (ELBSecurityPolicy-2016-08)', 'protocol', 'high'],
  ['infra/terraform/main.tf:30:tf-tls-private-key', 'RSA-4096', 'key-material', 'high'],
  ['infra/terraform/main.tf:36:tls-legacy-protocol', 'TLSv1', 'protocol', 'high'],
  ['infra/k8s/certificate.yaml:8:cert-manager-key', 'ECDSA P-384', 'certificate', 'high'],
  ['scripts/make-certs.sh:2:rsa-keygen', 'RSA-2048', 'key-material', 'high'],
  ['scripts/make-certs.sh:3:rsa-keygen', 'RSA-4096', 'key-material', 'high'],
  ['scripts/make-certs.sh:4:ssh-keygen', 'ECDSA P-384', 'key-material', 'high'],
  ['package.json:6:legacy-crypto-dependency', 'RSA via node-rsa', 'signature', 'high'],
  ['package.json:7:legacy-crypto-dependency', 'ECDSA or ECDH via elliptic', 'signature', 'high'],
  // Certificates (real X.509 generated with OpenSSL 4.1; only public certs are committed)
  ['services/api-gateway/certs/gateway.crt:1:pem-certificate', 'RSA-2048', 'certificate', 'high'],
  ['services/api-gateway/certs/partner-ec.crt:1:pem-certificate', 'EC P-384', 'certificate', 'high'],
  ['services/api-gateway/certs/legacy-sha1.crt:1:cert-weak-signature-hash', 'SHA-1', 'hash', 'medium'],
  // Test context lowers severity
  ['test/keys.test.js:3:rsa-keygen', 'RSA-1024', 'signature', 'low'],
];

test('every expected finding is detected with the right algorithm, primitive and severity', () => {
  const missing = [];
  for (const [key, alg, prim, sev] of EXPECTED) {
    const f = found.get(key);
    if (!f) {
      missing.push(key);
      continue;
    }
    assert.equal(f.algorithm, alg, `${key} algorithm`);
    assert.equal(f.primitive, prim, `${key} primitive`);
    assert.equal(f.severity, sev, `${key} severity`);
  }
  assert.deepEqual(missing, [], 'missing findings');
});

test('no unexpected findings in the fixture repo (precision)', () => {
  const expected = new Set(EXPECTED.map((e) => e[0]));
  // Lower-value extras we accept but do not pin in the table above.
  const tolerated = new Set(['deploy/ssh/sshd_config:3:ssh-host-key', 'services/api-gateway/certs/legacy-sha1.crt:1:pem-certificate']);
  const extra = result.findings.map((f) => `${f.path}:${f.line}:${f.ruleId}`).filter((k) => !expected.has(k) && !tolerated.has(k));
  assert.deepEqual(extra, []);
});

test('docs prose, identifiers and description strings do not fire', () => {
  assert.equal(result.findings.filter((f) => f.path.startsWith('docs/')).length, 0);
  assert.equal(result.findings.filter((f) => f.path === 'services/api-gateway/src/server.ts' && f.line <= 6).length, 0);
  assert.equal(result.findings.filter((f) => f.path === 'infra/k8s/rbac.yaml').length, 0);
  assert.equal(result.findings.filter((f) => f.path === 'services/billing/app/crypto_utils.py' && f.line === 6).length, 0);
});

test('post-quantum signals are found and never counted as findings', () => {
  const sig = result.pqSignals.map((s) => `${s.path}:${s.algorithm}`);
  for (const want of [
    'deploy/nginx/pq.conf:X25519MLKEM768',
    'services/edge/tls.go:X25519MLKEM768',
    'deploy/ssh/sshd_config.d/pq.conf:mlkem768x25519-sha256',
    'infra/terraform/main.tf:ML-DSA-65 (AWS KMS)',
    'infra/terraform/main.tf:X25519MLKEM768 (AWS ELB PQ policy)',
    'services/edge/mldsa.crt:ML-DSA-65',
    'rust/Cargo.toml:PQ library (ml-kem)',
    'services/billing/requirements.txt:PQ library (liboqs-python)',
    'services/auth/src/main/java/com/acme/auth/KeyService.java:ML-DSA-65',
    'scripts/make-certs.sh:ML-DSA-65',
  ])
    assert.ok(sig.includes(want), `missing PQ signal ${want}`);
  // hybrid-configured files raise no classical finding
  assert.equal(result.findings.filter((f) => ['deploy/nginx/pq.conf', 'services/edge/tls.go', 'deploy/ssh/sshd_config.d/pq.conf', 'services/edge/mldsa.crt'].includes(f.path)).length, 0);
  // the ELB PQ policy listener is not flagged
  assert.equal(result.findings.filter((f) => f.path === 'infra/terraform/main.tf' && f.line === 26).length, 0);
});

test('findings follow the contract shape', () => {
  const PRIMS = ['key-exchange', 'signature', 'encryption', 'hash', 'protocol', 'key-material', 'certificate'];
  for (const f of result.findings) {
    assert.match(f.id, /^[0-9a-f]{16}$/);
    assert.ok(f.snippet.length <= 200);
    assert.ok(PRIMS.includes(f.primitive), f.primitive);
    assert.ok(['shor-broken', 'grover-weakened', 'classically-weak'].includes(f.threat));
    assert.ok(['critical', 'high', 'medium', 'low'].includes(f.severity));
    assert.ok(['high', 'medium', 'low'].includes(f.confidence));
    assert.ok(['production', 'test', 'vendor', 'docs'].includes(f.context));
    assert.ok(['S', 'M', 'L'].includes(f.effort));
    assert.equal(typeof f.hndl, 'boolean');
    assert.ok(f.recommendation.replaceWith && f.recommendation.notes && f.recommendation.references.length);
    assert.ok(f.recommendation.references.every((r) => r.startsWith('https://')));
    assert.doesNotMatch(f.recommendation.notes + f.recommendation.replaceWith, /\u2014/, 'no em dashes');
  }
  assert.equal(new Set(result.findings.map((f) => f.id)).size, result.findings.length, 'ids unique');
});

test('ids are stable across runs', () => {
  const again = scanFiles(loadRepo('repo'));
  assert.deepEqual(again.findings.map((f) => f.id), result.findings.map((f) => f.id));
});

test('summary counts match findings', () => {
  const s = result.summary;
  assert.equal(s.total, result.findings.length);
  assert.equal(Object.values(s.bySeverity).reduce((a, b) => a + b, 0), s.total);
  assert.equal(Object.values(s.byPrimitive).reduce((a, b) => a + b, 0), s.total);
  assert.equal(Object.values(s.byAlgorithm).reduce((a, b) => a + b, 0), s.total);
  assert.equal(s.hndlCount, result.findings.filter((f) => f.hndl).length);
  assert.ok(s.readinessScore >= 0 && s.readinessScore <= 100);
  assert.ok(s.topRisks.length > 0 && s.topRisks.length <= 5);
  assert.match(s.topRisks[0], /critical/);
  assert.equal(result.scannedFiles + result.skippedFiles, loadRepo('repo').length);
});
