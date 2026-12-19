// Tests for the Rovo write action pq-create-plan-issues (app/src/rovo/actions.js): dry run first,
// confirm=true syncs through the same service as the project page button, idempotent re-runs,
// one wave only, input errors and Jira permission errors as text. No network, no Forge runtime.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createWriteHandlers, adaptCreateInput } from '../src/rovo/actions.js';
import * as actions from '../src/rovo/actions.js';
import { createService } from '../src/forge/service.js';
import { buildMigrationPlan, scanFiles } from '../src/scanner/index.js';
import { fakeJira, fakeDeps } from '../scripts/mock-forge.js';

const APP = join(dirname(fileURLToPath(import.meta.url)), '..');
const EM_DASH = new RegExp(String.fromCharCode(0x2014));
const FILES = [
  { path: 'src/tls.js', content: "const tls = require('tls');\ntls.createServer({ minVersion: 'TLSv1', ecdhCurve: 'prime256v1' });\n" },
  { path: 'src/keys.js', content: "const { generateKeyPairSync } = require('crypto');\ngenerateKeyPairSync('rsa', { modulusLength: 2048 });\n" },
  { path: 'src/hash.py', content: 'import hashlib\nhashlib.md5(data).hexdigest()\n' },
  { path: 'test/keys.test.js', content: "crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });\n" },
];
const plan = buildMigrationPlan(scanFiles(FILES, { repo: 'acme/api' }).findings);
const total = plan.waves.reduce((n, w) => n + (w.items.length ? w.items.length + 1 : 0), 0);

async function setup({ jiraOpts = {}, jira } = {}) {
  const jr = fakeJira({ projectKey: 'PAY', ...jiraOpts });
  const { deps } = fakeDeps({ jira: jira || jr.jira });
  await deps.storage.writePlan('acme:api', plan);
  await deps.storage.appendToIndex('acme:api');
  const h = createWriteHandlers({ getService: async () => ({ service: createService(deps), storage: deps.storage }), log: { error() {} } });
  return { jr, deps, h };
}

test('module exports the Forge handler named in the manifest', () => {
  assert.equal(typeof actions.createPlanIssues, 'function');
  const yml = readFileSync(join(APP, 'manifest.yml'), 'utf8');
  assert.match(yml, /- key: pq-create-plan-issues\n\s+name: Create plan issues\n\s+function: act-create-plan-issues\n\s+actionVerb: CREATE\n/);
  assert.match(yml, /- key: act-create-plan-issues\n\s+handler: rovo\/actions\.createPlanIssues\n/);
  assert.match(yml, /actions:[^]*- pq-create-plan-issues\n/);
  const mcp = yml.slice(yml.indexOf('rovo:mcp:'), yml.indexOf('\n  function:'));
  assert.ok(!mcp.includes('pq-create-plan-issues'), 'write action stays out of the MCP server');
  assert.match(yml, /confirm=true/);
  assert.doesNotMatch(yml, EM_DASH);
});

test('input adaptation: project from chat context, upper-cased, wave and confirm parsing, errors', () => {
  assert.deepEqual(adaptCreateInput({ context: { jira: { projectKey: 'pay' } } }).input, { projectKey: 'PAY', repo: undefined, wave: undefined, confirm: false });
  assert.equal(adaptCreateInput({ projectKey: 'OPS', wave: '2', confirm: 'yes' }).input.wave, 2);
  assert.equal(adaptCreateInput({ projectKey: 'OPS', confirm: 'yes' }).input.confirm, true);
  assert.equal(adaptCreateInput({ projectKey: 'OPS', confirm: 'maybe' }).input.confirm, false);
  assert.match(adaptCreateInput({}).error, /projectKey is required/);
  assert.match(adaptCreateInput({ projectKey: 'not a key' }).error, /not a Jira project key/);
  assert.match(adaptCreateInput({ projectKey: 'PAY', wave: 7 }).error, /wave must be 1, 2 or 3/);
});

test('without confirm it is a dry run: counts, no Jira writes', async () => {
  const { jr, h } = await setup();
  const r = await h.createPlanIssues({ projectKey: 'PAY' });
  assert.equal(r.data.ok, true);
  assert.equal(r.data.dryRun, true);
  assert.equal(r.data.toCreate, total);
  assert.equal(jr.issues.size, 0, 'nothing written');
  assert.match(r.text, /Not created yet/);
  assert.match(r.text, /confirm=true/);
  assert.match(r.text, /acme\/api/);
  assert.doesNotMatch(r.text, EM_DASH);
});

test('confirm=true creates epics and issues once, a re-run is unchanged', async () => {
  const { jr, h } = await setup();
  const r1 = await h.createPlanIssues({ projectKey: 'PAY', repo: 'acme/api', confirm: true });
  assert.equal(r1.data.ok, true);
  assert.equal(r1.data.created, total);
  assert.equal(r1.data.createdKeys.length, total);
  assert.equal(jr.issues.size, total);
  for (const k of r1.data.createdKeys) assert.ok(r1.text.includes(k), k);
  assert.doesNotMatch(r1.text, EM_DASH);
  const r2 = await h.createPlanIssues({ projectKey: 'PAY', confirm: true });
  assert.equal(r2.data.created, 0);
  assert.equal(r2.data.unchanged, total);
  assert.equal(jr.issues.size, total, 'no duplicates');
  const dry = await h.createPlanIssues({ projectKey: 'PAY' });
  assert.equal(dry.data.toCreate, 0);
});

test('one wave only touches that wave, the rest follows later without duplicates', async () => {
  const { jr, h } = await setup();
  const w = plan.waves.find((x) => x.items.length);
  const r = await h.createPlanIssues({ projectKey: 'PAY', wave: w.wave, confirm: true });
  assert.equal(r.data.created, w.items.length + 1);
  assert.ok([...jr.issues.values()].every((i) => i.fields.labels.includes(`pq-wave-${w.wave}`)));
  const all = await h.createPlanIssues({ projectKey: 'PAY', confirm: true });
  assert.equal(all.data.created, total - (w.items.length + 1));
  assert.equal(jr.issues.size, total);
  const empty = plan.waves.find((x) => !x.items.length);
  if (empty) {
    const e = await h.createPlanIssues({ projectKey: 'PAY', wave: empty.wave, confirm: true });
    assert.equal(e.data.ok, false);
    assert.match(e.text, /nothing to create/);
  }
});

test('unknown repo, no scans, permission errors come back as text, never throw', async () => {
  const { h } = await setup();
  const unknown = await h.createPlanIssues({ projectKey: 'PAY', repo: 'acme/nope', confirm: true });
  assert.equal(unknown.data.ok, false);
  assert.match(unknown.text, /No scan is stored for acme\/nope/);

  const jira = async () => ({ ok: false, status: 403, data: { errorMessages: ['nope'] } });
  const denied = await (await setup({ jira })).h.createPlanIssues({ projectKey: 'PAY', confirm: true });
  assert.equal(denied.data.ok, false);
  assert.match(denied.text, /permission/);

  const { deps } = fakeDeps({ jira: fakeJira({ projectKey: 'PAY' }).jira });
  const empty = createWriteHandlers({ getService: async () => ({ service: createService(deps), storage: deps.storage }) });
  const none = await empty.createPlanIssues({ projectKey: 'PAY' });
  assert.match(none.text, /No scan is stored for any repo/);

  const broken = createWriteHandlers({ getService: async () => { throw new Error('internal detail'); }, log: { error() {} } });
  const b = await broken.createPlanIssues({ projectKey: 'PAY', confirm: true });
  assert.equal(b.data.ok, false);
  assert.ok(!b.text.includes('internal detail'));
});
