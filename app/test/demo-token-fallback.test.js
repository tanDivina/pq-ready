// Dec 20 2026: the demo repo token expires (Bitbucket emailed a 1-day warning). The demo repo is
// public, so a refused token must fall back to anonymous access instead of failing the judges' scan.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { demoFallbackFetch } from '../src/forge/service.js';

const res = (status) => ({ status, ok: status < 400, headers: { get: () => null } });

test('a refused demo token is retried without Authorization', async () => {
  const calls = [];
  const f = demoFallbackFetch(async (url, init) => { calls.push(init.headers); return res(init.headers.Authorization ? 401 : 200); });
  const r = await f('https://api.bitbucket.org/2.0/repositories/pq-ready-demo/harbor-pay', { method: 'GET', headers: { Accept: 'application/json', Authorization: 'Bearer expired' } });
  assert.equal(r.status, 200);
  assert.equal(calls.length, 2);
  assert.equal(calls[1].Authorization, undefined);
  assert.equal(calls[1].Accept, 'application/json');
});

test('a working demo token is used once, and other errors are not retried', async () => {
  let n = 0;
  const ok = demoFallbackFetch(async () => { n++; return res(200); });
  assert.equal((await ok('u', { headers: { Authorization: 'Bearer good' } })).status, 200);
  assert.equal(n, 1);
  n = 0;
  const notFound = demoFallbackFetch(async () => { n++; return res(404); });
  assert.equal((await notFound('u', { headers: { Authorization: 'Bearer good' } })).status, 404);
  assert.equal(n, 1);
});
