// Regression gate: the scanner must keep full recall and zero false positives on demo-repo/EXPECTED.md.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const script = fileURLToPath(new URL('../scripts/eval-demo.js', import.meta.url));
const r = JSON.parse(execFileSync(process.execPath, [script], { encoding: 'utf8' }));

test('demo-repo: every required planted finding is found', () => {
  assert.deepEqual(r.misses, []);
  assert.equal(r.recall.found, r.recall.required);
});

test('demo-repo: no precision trap is flagged (prose docs, SHA-256, AES-256, PQ code)', () => {
  assert.deepEqual(r.fpList, []);
});

test('demo-repo: all four already-migrated PQ usages are reported as positive signals', () => {
  assert.ok(r.pqSignals.every((p) => p.signal), JSON.stringify(r.pqSignals));
});

test('demo-repo PR branch: diff adds exactly the new RSA-4096 keygen and RSA encryption', () => {
  assert.equal(r.pr.added.length, 2);
  assert.match(r.pr.added[0], /keys\.ts:37 rsa-keygen RSA-4096 critical/);
  assert.match(r.pr.added[1], /keys\.ts:46 rsa-encrypt RSA critical/);
  assert.deepEqual(r.pr.removed, []);
  assert.equal(r.pr.line24IdStable, true);
});
