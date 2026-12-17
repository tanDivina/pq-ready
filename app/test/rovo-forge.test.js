import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanFiles, buildMigrationPlan } from '../src/scanner/index.js';
import { DEFAULT_KEYS, TOOL_SCHEMAS, TOOLS } from '../src/rovo/index.js';
import * as forge from '../src/rovo/forge.js';
import {
  createHandlers, kvsStore, splitScanForStorage, normalizeRepoId, resolveRepo, adaptInput,
  payloadInputs, ACTION_KEYS, ACTION_INPUTS, partKey, KVS_KEY_RE,
} from '../src/rovo/forge.js';
import { loadRepo } from './helpers/load.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const REPO = 'acme:payments';
const OTHER = 'acme:web';
const scan = scanFiles(loadRepo('repo'), { repo: 'acme/payments', commit: 'abc123' });
const plan = buildMigrationPlan(scan.findings);
const EM_DASH = new RegExp(String.fromCharCode(0x2014));

/** Fake @forge/kvs: records reads, rejects keys Forge would reject, never writes. */
function fakeKvs(initial = {}) {
  const data = new Map(Object.entries(initial));
  const reads = [];
  return {
    reads,
    async get(key) {
      if (!KVS_KEY_RE.test(key)) throw new Error(`invalid key ${key}`);
      reads.push(key);
      return data.has(key) ? structuredClone(data.get(key)) : undefined;
    },
    async set() { throw new Error('actions must not write'); },
  };
}

function seeded(extra = {}) {
  return fakeKvs({
    [DEFAULT_KEYS.index]: [OTHER, REPO],
    [DEFAULT_KEYS.latest(REPO)]: scan,
    [DEFAULT_KEYS.plan(REPO)]: plan,
    ...extra,
  });
}

function handlersFor(kvs, log = { error() {} }) {
  return createHandlers({ getKvs: async () => kvs, log });
}

// Rovo action payload shape from the Forge docs: inputs at the top level, product ids in payload.context.
const jiraContext = { cloudId: 'c-1', moduleKey: 'pq-list-findings', jira: { projectKey: 'PAY', projectId: 1 } };

test('module exports one Forge handler per tool', () => {
  for (const name of Object.keys(TOOLS)) {
    assert.equal(typeof forge[name], 'function', name);
    assert.ok(ACTION_KEYS[name], name);
    assert.ok(ACTION_INPUTS[name], name);
  }
});

test('scanSummary through a Rovo payload reads KVS and shows ws/slug to people', async () => {
  const kvs = seeded();
  const h = handlersFor(kvs);
  const r = await h.scanSummary({ repo: 'acme/payments', context: jiraContext }, { principal: { accountId: 'u1' } });
  assert.equal(r.data.found, true);
  assert.equal(r.data.repo, REPO);
  assert.equal(r.data.summary.readinessScore, scan.summary.readinessScore);
  assert.match(r.text, /\*\*acme\/payments\*\*/);
  assert.ok(!r.text.includes('acme:payments'));
  assert.ok(kvs.reads.includes(DEFAULT_KEYS.latest(REPO)));
  assert.ok(kvs.reads.every((k) => !k.includes('/')));
});

test('no repo uses the newest indexed repo', async () => {
  const r = await handlersFor(seeded()).scanSummary({ context: jiraContext });
  assert.equal(r.data.repo, REPO);
  assert.match(r.text, /most recently indexed/);
});

test('repo forms: URL, .git, colon, case and bare slug all resolve', async () => {
  const h = handlersFor(seeded());
  for (const repo of ['https://bitbucket.org/acme/payments/src/main/', 'acme/payments.git', 'acme:payments', 'ACME/Payments', 'payments', 'git@bitbucket.org:acme/payments.git']) {
    const r = await h.scanSummary({ repo });
    assert.equal(r.data.found, true, repo);
    assert.equal(r.data.repo, REPO, repo);
  }
});

test('ambiguous bare slug asks for the workspace', async () => {
  const kvs = fakeKvs({ [DEFAULT_KEYS.index]: ['acme:payments', 'other:payments'] });
  const r = await handlersFor(kvs).scanSummary({ repo: 'payments' });
  assert.equal(r.data.ok, false);
  assert.match(r.text, /acme\/payments, other\/payments/);
});

test('unknown or invalid repo never throws', async () => {
  const h = handlersFor(seeded());
  const r1 = await h.scanSummary({ repo: 'nobody/nothing' });
  assert.equal(r1.data.found, false);
  assert.match(r1.text, /No scan stored for nobody\/nothing/);
  const r2 = await h.scanSummary({ repo: 'bad{repo}/x y$' });
  assert.equal(r2.data.ok, false);
  assert.match(r2.text, /not a valid Bitbucket repository/);
});

test('listFindings: comma lists, aliases, boolean strings and codeContext', async () => {
  const h = handlersFor(seeded());
  const r = await h.listFindings({ repo: 'acme/payments', severity: 'Critical, high', primitive: 'kex', hndl: 'true', codeContext: 'prod', limit: '5', context: jiraContext });
  assert.ok(r.data.total > 0);
  assert.ok(r.data.returned <= 5);
  for (const f of r.data.findings) {
    assert.ok(['critical', 'high'].includes(f.severity));
    assert.equal(f.primitive, 'key-exchange');
    assert.equal(f.hndl, true);
    assert.equal(f.context, 'production');
  }
  const expected = scan.findings.filter((f) => ['critical', 'high'].includes(f.severity) && f.primitive === 'key-exchange' && f.hndl && f.context === 'production').length;
  assert.equal(r.data.total, expected);
});

test('payload.context (product ids) is never used as the code-context filter', async () => {
  const h = handlersFor(seeded());
  const r = await h.listFindings({ repo: REPO, context: jiraContext, limit: 100 });
  assert.equal(r.data.total, scan.findings.length);
});

test('invalid filter values return a helpful message instead of an empty list', async () => {
  const h = handlersFor(seeded());
  const r = await h.listFindings({ severity: 'urgent' });
  assert.equal(r.data.ok, false);
  assert.match(r.text, /severity "urgent" is not one of critical, high, medium, low/);
  const w = await h.migrationPlan({ wave: 7 });
  assert.match(w.text, /wave must be 1, 2 or 3/);
});

test('explainFinding finds an id, also with brackets; missing id is explained', async () => {
  const h = handlersFor(seeded());
  const id = scan.findings[0].id;
  const r = await h.explainFinding({ findingId: `[${id}]`, context: jiraContext });
  assert.equal(r.data.found, true);
  assert.equal(r.data.finding.id, id);
  const m = await h.explainFinding({});
  assert.match(m.text, /findingId is required/);
});

test('migrationPlan reads the stored plan and filters a wave given as a string', async () => {
  const kvs = seeded();
  const r = await handlersFor(kvs).migrationPlan({ wave: '1' });
  assert.ok(kvs.reads.includes(DEFAULT_KEYS.plan(REPO)));
  assert.equal(r.data.waves.length, 1);
  assert.equal(r.data.waves[0].wave, 1);
});

test('checkSnippet runs without touching KVS and never logs the code', async () => {
  const logged = [];
  let kvsCalls = 0;
  const h = createHandlers({ getKvs: async () => { kvsCalls++; return fakeKvs(); }, log: { error: (m) => logged.push(m) } });
  const code = "const { generateKeyPairSync } = require('crypto');\nconst k = generateKeyPairSync('rsa', { modulusLength: 2048 });";
  const r = await h.checkSnippet({ code, language: 'javascript', context: jiraContext });
  assert.ok(r.data.findings.length >= 1);
  assert.equal(r.data.stored, false);
  assert.equal(kvsCalls, 0);
  const e = await h.checkSnippet({ code: '   ' });
  assert.match(e.text, /code is required/);
  assert.equal(logged.length, 0);
});

test('MCP bridges that nest arguments are accepted', async () => {
  const h = handlersFor(seeded());
  const r = await h.listFindings({ arguments: { severity: 'critical', limit: 3 } });
  assert.ok(r.data.findings.every((f) => f.severity === 'critical'));
  assert.deepEqual(payloadInputs({ input: { repo: 'a/b' } }), { repo: 'a/b' });
  assert.deepEqual(payloadInputs({ repo: 'a/b', context: { cloudId: 'x' } }), { repo: 'a/b' });
});

test('KVS failure becomes a plain answer and logs only the tool name and reason', async () => {
  const logged = [];
  const broken = { async get() { throw new Error('rate limited'); } };
  const h = createHandlers({ getKvs: async () => broken, log: { error: (m) => logged.push(m) } });
  const r = await h.scanSummary({ repo: 'acme/payments' });
  assert.equal(r.data.ok, false);
  assert.match(r.text, /could not answer that right now/);
  assert.equal(logged.length, 1);
  assert.match(logged[0], /scanSummary failed: rate limited/);
});

test('chunked scans round-trip through splitScanForStorage and kvsStore', async () => {
  const { header, parts } = splitScanForStorage(scan, 8_000);
  assert.ok(parts.length > 1);
  assert.equal(header.findingsParts, parts.length);
  assert.equal(header.findings.length, 0);
  for (const p of parts) assert.ok(Buffer.byteLength(JSON.stringify(p)) <= 8_000);
  const key = DEFAULT_KEYS.latest(REPO);
  const init = { [DEFAULT_KEYS.index]: [REPO], [key]: header };
  parts.forEach((p, i) => { init[partKey(key, i)] = p; });
  const store = kvsStore(fakeKvs(init));
  const back = await store.get(key);
  assert.equal(back.findingsParts, undefined);
  assert.deepEqual(back.findings, scan.findings);
  const r = await handlersFor(fakeKvs(init)).scanSummary({});
  assert.equal(r.data.summary.total, scan.summary.total);
  assert.equal(splitScanForStorage(scan).parts.length, 0);
});

test('a missing chunk is reported, not silently dropped', async () => {
  const { header, parts } = splitScanForStorage(scan, 8_000);
  const key = DEFAULT_KEYS.latest(REPO);
  const init = { [DEFAULT_KEYS.index]: [REPO], [key]: header, [partKey(key, 0)]: parts[0] };
  const r = await handlersFor(fakeKvs(init)).listFindings({});
  assert.equal(r.data.ok, false);
  assert.match(r.text, /stored scan is incomplete/);
});

test('normalizeRepoId and resolveRepo basics', async () => {
  assert.equal(normalizeRepoId(' acme/payments '), 'acme:payments');
  assert.equal(normalizeRepoId('https://api.bitbucket.org/2.0/repositories/acme/payments'), 'acme:payments');
  assert.equal(normalizeRepoId(''), '');
  const store = kvsStore(seeded());
  assert.deepEqual(await resolveRepo(store, undefined), { repo: undefined });
  assert.deepEqual(await resolveRepo(store, 'web'), { repo: OTHER });
});

test('adaptInput drops unknown fields and keeps tool inputs valid for TOOL_SCHEMAS', () => {
  for (const [name, payload] of [
    ['scanSummary', { repo: 'a/b', bogus: 1 }],
    ['listFindings', { severity: 'high', primitive: 'signatures', hndl: false, codeContext: 'test', limit: 3, path: 'src/' }],
    ['explainFinding', { findingId: 'x1' }],
    ['migrationPlan', { wave: 2, limit: 4 }],
    ['checkSnippet', { code: 'x', language: 'go', filename: 'main.go' }],
  ]) {
    const { input, error } = adaptInput(name, payload);
    assert.equal(error, undefined, name);
    const props = Object.keys(TOOL_SCHEMAS[name].inputSchema.properties);
    for (const k of Object.keys(input)) assert.ok(props.includes(k), `${name}.${k}`);
  }
});

test('manifest fragment matches ACTION_KEYS, ACTION_INPUTS and handler names', () => {
  const yml = readFileSync(join(ROOT, 'docs', 'rovo-manifest-fragment.yml'), 'utf8');
  for (const [name, key] of Object.entries(ACTION_KEYS)) {
    const start = yml.indexOf(`- key: ${key}\n`);
    assert.ok(start > 0, key);
    const next = yml.indexOf('\n    - key: ', start + 1);
    const block = yml.slice(start, next === -1 ? undefined : next);
    for (const [input, type] of Object.entries(ACTION_INPUTS[name])) {
      assert.match(block, new RegExp(`\\n        ${input}:\\n(?:          [^\\n]*\\n)*?          type: ${type}\\n`), `${key}.${input}`);
    }
    const req = TOOL_SCHEMAS[name].inputSchema.required || [];
    for (const r of req) assert.match(block, new RegExp(`${r}:\\n[^\\n]*\\n\\s+type: \\w+\\n\\s+required: true`), `${key}.${r} required`);
    assert.match(yml, new RegExp(`handler: rovo/forge\\.${name}\\n`), `handler ${name}`);
    assert.match(yml, new RegExp(`rovo:mcp:[^]*- ${key}\\n`), `mcp tool ${key}`);
  }
  assert.match(yml, /Where are we most exposed to harvest-now-decrypt-later\?/);
  assert.match(yml, /What should we fix first this sprint\?/);
  assert.doesNotMatch(yml, EM_DASH);
});

test('agent-facing copy has no em dashes', async () => {
  const skill = readFileSync(join(ROOT, 'skills', 'pq-ready', 'SKILL.md'), 'utf8');
  assert.doesNotMatch(skill, EM_DASH);
  const h = handlersFor(seeded());
  for (const r of [
    await h.scanSummary({}), await h.listFindings({ limit: 100 }), await h.migrationPlan({}),
    await h.explainFinding({ findingId: scan.findings[0].id }), await h.listFindings({ severity: 'x' }),
  ]) assert.doesNotMatch(r.text, EM_DASH);
});
