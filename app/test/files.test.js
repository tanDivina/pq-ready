import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanFiles, classifyContext, detectLanguage } from '../src/scanner/index.js';

test('context classification from paths', () => {
  const cases = {
    'src/server.js': 'production',
    'services/api/main.go': 'production',
    'node_modules/jsonwebtoken/sign.js': 'vendor',
    'vendor/github.com/x/y.go': 'vendor',
    'third_party/openssl/ssl.c': 'vendor',
    'test/keys.js': 'test',
    'src/__tests__/a.js': 'test',
    'pkg/crypto/keys_test.go': 'test',
    'app/test_crypto.py': 'test',
    'src/main/java/AuthTest.java': 'production'.replace('production', 'test'),
    'src/test/java/com/a/Auth.java': 'test',
    'lib/a.spec.ts': 'test',
    'testdata/key.pem': 'test',
    'docs/setup.md': 'docs',
    'examples/client.py': 'docs',
    'README.md': 'docs',
    'contest/app.js': 'production',
    'latest/app.js': 'production',
  };
  for (const [p, want] of Object.entries(cases)) assert.equal(classifyContext(p), want, p);
});

test('language detection', () => {
  const cases = {
    'a.js': 'js', 'a.tsx': 'ts', 'a.py': 'py', 'A.java': 'java', 'a.kt': 'kotlin', 'a.go': 'go', 'a.cs': 'cs', 'a.rb': 'rb',
    'a.php': 'php', 'a.rs': 'rust', 'a.c': 'c', 'a.swift': 'swift', 'run.sh': 'shell', 'Dockerfile': 'shell',
    'nginx.conf': 'config', 'sites-available/default': 'config', 'sshd_config': 'config', 'main.tf': 'terraform',
    'cert.pem': 'pem', 'id_rsa.pub': 'pem', 'package.json': 'manifest', 'requirements-dev.txt': 'manifest', 'Cargo.toml': 'manifest',
    'x.yaml': 'yaml', 'notes.md': 'docs', 'LICENSE': 'text',
  };
  for (const [p, want] of Object.entries(cases)) assert.equal(detectLanguage(p), want, p);
});

test('binaries, minified bundles, lockfiles and oversized files are skipped', () => {
  const big = 'x'.repeat(2 * 1024 * 1024);
  const minified = "var a=require('crypto');" + "a.createECDH('prime256v1');".repeat(400);
  const r = scanFiles([
    { path: 'logo.png', content: '\u0089PNG' },
    { path: 'blob.dat', content: 'abc\u0000def createECDH("prime256v1")' },
    { path: 'dist/app.min.js', content: "crypto.createECDH('prime256v1')" },
    { path: 'dist/app.js', content: minified },
    { path: 'package-lock.json', content: '{"node-rsa": "1.0.0"}' },
    { path: 'src/huge.js', content: big },
    { path: 'src/ok.js', content: "crypto.createECDH('prime256v1');\n" },
  ]);
  assert.equal(r.scannedFiles, 1);
  assert.equal(r.skippedFiles, 6);
  assert.deepEqual(
    r.skipped.map((s) => s.reason).sort(),
    ['binary', 'binary', 'lockfile', 'minified', 'minified', 'too-large'],
  );
  assert.equal(r.findings.length, 1);
});

test('binary keystores are flagged by path without reading them', () => {
  const r = scanFiles([{ path: 'src/main/resources/server.p12', content: '' }, { path: 'android/release.jks', content: null }]);
  assert.equal(r.findings.length, 2);
  assert.ok(r.findings.every((f) => f.ruleId === 'keystore-file' && f.confidence === 'low'));
});

test('vendored and test code is reported at lower severity than production', () => {
  const code = "const e = crypto.createECDH('prime256v1');\n";
  const r = scanFiles([
    { path: 'src/a.js', content: code },
    { path: 'node_modules/lib/a.js', content: code },
    { path: 'test/a.js', content: code },
  ]);
  const sev = Object.fromEntries(r.findings.map((f) => [f.context, f.severity]));
  assert.deepEqual(sev, { production: 'critical', vendor: 'high', test: 'medium' });
});

test('empty input and malformed entries do not throw', () => {
  const r = scanFiles([]);
  assert.equal(r.summary.total, 0);
  assert.equal(r.summary.readinessScore, 100);
  const r2 = scanFiles([null, { path: 'a.js' }, { content: 'x' }]);
  assert.equal(r2.findings.length, 0);
});
