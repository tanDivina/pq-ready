import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import jwt from 'jsonwebtoken';

// Test-only keypair; never leaves the process.
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });

test('rejects tokens signed with a different key', () => {
  const other = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const token = jwt.sign({ sub: 'svc-ledger' }, other.privateKey, { algorithm: 'RS256' });
  assert.throws(() => jwt.verify(token, publicKey, { algorithms: ['RS256'] }));
});

test('accepts tokens signed with the gateway key', () => {
  const token = jwt.sign({ sub: 'svc-ledger' }, privateKey, { algorithm: 'RS256' });
  const claims = jwt.verify(token, publicKey, { algorithms: ['RS256'] }) as jwt.JwtPayload;
  assert.equal(claims.sub, 'svc-ledger');
});
