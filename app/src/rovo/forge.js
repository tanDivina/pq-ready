// Forge handlers for the PQ Ready Rovo actions and the rovo:mcp tools.
//
// One handler per tool. Rovo chat (rovo:agent -> action) and MCP clients (rovo:mcp -> the same action
// keys) both call the action's Forge function as `handler(payload, context)`:
//   payload: the action inputs at the top level, plus `payload.context` with product ids
//            (cloudId, moduleKey, and `jira: {projectKey, issueKey, ...}` when invoked from Jira).
//   context: invocation context (principal.accountId, installContext, ...).
// Docs: developer.atlassian.com/platform/forge/manifest-reference/modules/rovo-action/ ("Writing your
// action", "Returning data") and .../rovo-mcp/. The return value can be a string or a JSON object.
//
// The handlers adapt that payload to `TOOLS[name](input, { store })` from ./index.js and return
// `{ text, data }`: `text` is plain-language markdown the agent can quote, `data` is structured.
// Handlers never throw: every failure comes back as a `text` the agent can relay.
//
// Storage: KVS through `kvsStore(kvs)`, which reassembles chunked scans (docs/ARCHITECTURE.md,
// "Storage keys" and "Chunking"). `@forge/kvs` is imported lazily so this file also loads in
// `node --test` without the Forge runtime; tests inject a fake with `createHandlers({ getKvs })`.
//
// Manifest wiring: docs/rovo-manifest-fragment.yml (handlers `rovo/forge.<name>`).

import { TOOLS, TOOL_SCHEMAS, DEFAULT_KEYS } from './index.js';

export const ACTION_KEYS = {
  scanSummary: 'pq-scan-summary',
  listFindings: 'pq-list-findings',
  explainFinding: 'pq-explain-finding',
  migrationPlan: 'pq-migration-plan',
  checkSnippet: 'pq-check-snippet',
};

/** KVS key rule from the Forge KVS docs; `/` is not allowed. */
export const KVS_KEY_RE = /^(?!\s+$)[a-zA-Z0-9:._\s\-#]+$/;
/** Chunk size for scans (KVS values max out at 240 KiB; stay well under). */
export const CHUNK_BYTES = 200_000;
/** Rovo action data limit is 5 MB; keep the response well under it. */
export const MAX_RESPONSE_BYTES = 4_000_000;

const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const PRIMITIVES = ['key-exchange', 'signature', 'encryption', 'hash', 'protocol', 'key-material', 'certificate'];
const CODE_CONTEXTS = ['production', 'test', 'vendor', 'docs'];
const PRIMITIVE_ALIASES = {
  kex: 'key-exchange', 'key-agreement': 'key-exchange', 'key-exchanges': 'key-exchange',
  signing: 'signature', signatures: 'signature', sign: 'signature',
  encrypt: 'encryption', cipher: 'encryption', ciphers: 'encryption',
  hashes: 'hash', hashing: 'hash', digest: 'hash',
  protocols: 'protocol', tls: 'protocol',
  key: 'key-material', keys: 'key-material', 'private-key': 'key-material',
  cert: 'certificate', certs: 'certificate', certificates: 'certificate',
};
const CONTEXT_ALIASES = { prod: 'production', tests: 'test', vendored: 'vendor', doc: 'docs', documentation: 'docs' };

// ---------------------------------------------------------------------------------------------
// Storage adapter

const byteLen = (v) => Buffer.byteLength(JSON.stringify(v), 'utf8');
/** Forge KVS rejects values over 240 KiB (developer.atlassian.com/platform/forge/platform-quotas-and-limits/). */
export const KVS_MAX_BYTES = 240 * 1024;
/**
 * Key of chunk `n` of a chunked record. Versioned parts (`key:v3:part:0`) let a rescan write a new
 * set of parts and switch the header last, so a reader never mixes an old header with new parts.
 * Unversioned keys (`key:part:0`) are still read for records written before versioning.
 */
export const partKey = (key, n, version) => (version ? `${key}:v${version}:part:${n}` : `${key}:part:${n}`);

/**
 * `ctx.store` backed by Forge KVS. `get(key)` returns undefined for missing or invalid keys and
 * reassembles chunked records:
 * - scans: a header `{...scan, findings: [], findingsParts: n, partsVersion?}` at `key` plus parts,
 *   each a findings array (legacy) or `{findings, pqSignals}`;
 * - plans: a header `{...plan, waves: [{...wave, items: []}], planParts: n, partsVersion?}` plus parts,
 *   each `{items: [{wave, item}]}`.
 * @param {{get(key: string): Promise<any>}} kvs
 */
export function kvsStore(kvs) {
  async function readParts(key, n, version) {
    const parts = await Promise.all(Array.from({ length: n }, (_, i) => kvs.get(partKey(key, i, version))));
    const missing = parts.findIndex((p) => !p);
    if (missing !== -1) {
      throw new StoreError(`stored record is incomplete (part ${missing} of ${n} missing); a rescan may be in progress`);
    }
    return parts;
  }
  return {
    async get(key) {
      if (typeof key !== 'string' || key.length > 500 || !KVS_KEY_RE.test(key)) return undefined;
      const value = await kvs.get(key);
      if (!value || typeof value !== 'object') return value;
      if (Number.isInteger(value.findingsParts) && value.findingsParts > 0) {
        let parts;
        try { parts = await readParts(key, value.findingsParts, value.partsVersion); } catch (e) {
          throw new StoreError(e.message.replace('stored record', 'stored scan'));
        }
        const { findingsParts, partsVersion, ...header } = value;
        return {
          ...header,
          findings: parts.flatMap((p) => (Array.isArray(p) ? p : p.findings || [])),
          pqSignals: [...(header.pqSignals || []), ...parts.flatMap((p) => (Array.isArray(p) ? [] : p.pqSignals || []))],
        };
      }
      if (Number.isInteger(value.planParts) && value.planParts > 0) {
        const parts = await readParts(key, value.planParts, value.partsVersion);
        const { planParts, partsVersion, ...header } = value;
        const waves = (header.waves || []).map((w) => ({ ...w, items: [...(w.items || [])] }));
        const byWave = new Map(waves.map((w) => [w.wave, w]));
        for (const p of parts) for (const { wave, item } of p.items || []) if (byWave.has(wave)) byWave.get(wave).items.push(item);
        return { ...header, waves };
      }
      return value;
    },
  };
}

/** Packs entries into arrays whose JSON stays under `maxBytes` (an entry alone over it gets its own part). */
function pack(entries, maxBytes, overhead = 32) {
  const parts = [];
  let cur = [];
  let size = overhead;
  for (const e of entries) {
    const s = byteLen(e) + 1;
    if (cur.length && size + s > maxBytes) { parts.push(cur); cur = []; size = overhead; }
    cur.push(e);
    size += s;
  }
  if (cur.length) parts.push(cur);
  return parts;
}

/**
 * Pure helper for the scan writer: splits a scan into `{ header, parts }` the way `kvsStore` reads it.
 * Findings and PQ signals both move into parts, so only summary, meta and the (capped) skipped list
 * stay in the header. Small scans come back as `{ header: scan, parts: [] }`. Write parts first, header last.
 */
export function splitScanForStorage(scan, maxBytes = CHUNK_BYTES) {
  if (byteLen(scan) <= maxBytes) return { header: scan, parts: [] };
  const tagged = [
    ...(scan.findings || []).map((f) => ['findings', f]),
    ...(scan.pqSignals || []).map((s) => ['pqSignals', s]),
  ];
  const parts = pack(tagged, maxBytes).map((chunk) => {
    const p = { findings: [], pqSignals: [] };
    for (const [field, v] of chunk) p[field].push(v);
    return p;
  });
  if (!parts.length) parts.push({ findings: [], pqSignals: [] });
  return { header: { ...scan, findings: [], pqSignals: [], findingsParts: parts.length }, parts };
}

/** Same for a migration plan: wave headers stay, plan items move into parts. */
export function splitPlanForStorage(plan, maxBytes = CHUNK_BYTES) {
  if (byteLen(plan) <= maxBytes) return { header: plan, parts: [] };
  const flat = [];
  for (const w of plan.waves || []) for (const item of w.items || []) flat.push({ wave: w.wave, item });
  const parts = pack(flat, maxBytes).map((items) => ({ items }));
  if (!parts.length) parts.push({ items: [] });
  return { header: { ...plan, waves: (plan.waves || []).map((w) => ({ ...w, items: [] })), planParts: parts.length }, parts };
}

class StoreError extends Error {}

// ---------------------------------------------------------------------------------------------
// Input adaptation

/**
 * Normalizes what a person or an LLM types as a repo into the stored repoId form `workspace:slug`.
 * Accepts `ws/slug`, `ws:slug`, `https://bitbucket.org/ws/slug(.git)(/src/...)`, or a bare slug.
 */
export function normalizeRepoId(raw) {
  if (raw === undefined || raw === null) return '';
  let s = String(raw).trim().replace(/^['"`]+|['"`]+$/g, '');
  if (!s) return '';
  s = s.replace(/^[a-z]+:\/\/(?:[^@/]+@)?/i, '').replace(/^git@bitbucket\.org:/i, '');
  s = s.replace(/^(?:www\.)?(?:api\.)?bitbucket\.org\/(?:2\.0\/repositories\/)?/i, '');
  const segs = s.split(/[/:]/).filter(Boolean);
  if (segs.length >= 2) return `${segs[0]}:${segs[1].replace(/\.git$/i, '')}`;
  return (segs[0] || '').replace(/\.git$/i, '');
}

/**
 * Resolves a repo input against the index: exact, case-insensitive, or a unique slug match.
 * Returns `{ repo }` (possibly undefined = let the tool pick the newest) or `{ error }`.
 */
export async function resolveRepo(store, raw, keys = DEFAULT_KEYS) {
  const wanted = normalizeRepoId(raw);
  if (!wanted) return { repo: undefined };
  const index = ((await store.get(keys.index)) || []).map(String);
  const norm = index.map((r) => ({ r, n: normalizeRepoId(r).toLowerCase() }));
  const lw = wanted.toLowerCase();
  const exact = norm.find((x) => x.n === lw);
  if (exact) return { repo: exact.r };
  if (!wanted.includes(':')) {
    const bySlug = norm.filter((x) => x.n.split(':')[1] === lw);
    if (bySlug.length === 1) return { repo: bySlug[0].r };
    if (bySlug.length > 1) {
      return { error: `"${raw}" matches more than one scanned repo: ${bySlug.map((x) => display(x.r)).join(', ')}. Say which workspace.` };
    }
  }
  if (!KVS_KEY_RE.test(wanted)) return { error: `"${raw}" is not a valid Bitbucket repository name. Use workspace/repo.` };
  return { repo: wanted };
}

/** `ws:slug` shown to people as `ws/slug`. */
export const display = (repoId) => String(repoId).replace(':', '/');

function str(v) {
  if (v === undefined || v === null) return undefined;
  const s = String(v).trim();
  return s ? s : undefined;
}

function int(v) {
  if (v === undefined || v === null || v === '') return undefined;
  const n = typeof v === 'number' ? v : Number.parseInt(String(v).trim(), 10);
  return Number.isFinite(n) ? Math.trunc(n) : NaN;
}

function bool(v) {
  if (typeof v === 'boolean') return v;
  if (v === undefined || v === null || v === '') return undefined;
  const s = String(v).trim().toLowerCase();
  if (['true', 'yes', 'y', '1', 'only'].includes(s)) return true;
  if (['false', 'no', 'n', '0'].includes(s)) return false;
  return undefined;
}

/** "High, critical" or ["high"] -> ["high", "critical"], mapped through aliases. */
function list(v, allowed, aliases = {}) {
  if (v === undefined || v === null || v === '') return { values: [] };
  const raw = (Array.isArray(v) ? v : String(v).split(/[,;|]|\s+and\s+|\s+or\s+/i))
    .map((x) => String(x).trim().toLowerCase().replace(/[\s_]+/g, '-'))
    .filter(Boolean);
  const values = [];
  const bad = [];
  for (const r of raw) {
    const m = allowed.includes(r) ? r : aliases[r] || (allowed.includes(r.replace(/s$/, '')) ? r.replace(/s$/, '') : null);
    if (m) { if (!values.includes(m)) values.push(m); } else bad.push(r);
  }
  return { values, bad };
}

/**
 * The tool inputs live at the top level of the payload. `payload.context` is the product context
 * object, never a tool input. Some MCP bridges nest arguments under `arguments` or `input`; accept that.
 */
export function payloadInputs(payload) {
  if (!payload || typeof payload !== 'object') return {};
  const { context, ...rest } = payload;
  for (const k of ['arguments', 'input', 'inputs']) {
    const nested = rest[k];
    if (nested && typeof nested === 'object' && !Array.isArray(nested) && Object.keys(rest).length === 1) return { ...nested };
  }
  // A string `context` cannot be the product context; treat it as the code-context filter.
  if (typeof context === 'string') rest.codeContext ??= context;
  return rest;
}

/**
 * Maps a raw action payload to `{ input }` for TOOLS[name], or `{ error }` with a message the agent
 * can relay. Manifest inputs are flat (string | integer | number | boolean), so arrays arrive as
 * comma strings and the `context` filter is named `codeContext` (payload.context is reserved).
 */
export function adaptInput(name, payload) {
  const p = payloadInputs(payload);
  const input = {};
  const errors = [];
  const repo = str(p.repo ?? p.repository ?? p.repoId);
  if (repo && name !== 'checkSnippet') input.repo = repo;

  if (name === 'listFindings') {
    const sev = list(p.severity, SEVERITIES);
    const prim = list(p.primitive, PRIMITIVES, PRIMITIVE_ALIASES);
    if (sev.bad && sev.bad.length) errors.push(`severity "${sev.bad.join(', ')}" is not one of ${SEVERITIES.join(', ')}`);
    if (prim.bad && prim.bad.length) errors.push(`primitive "${prim.bad.join(', ')}" is not one of ${PRIMITIVES.join(', ')}`);
    if (sev.values.length) input.severity = sev.values;
    if (prim.values.length) input.primitive = prim.values;
    const path = str(p.path);
    if (path) input.path = path;
    const hndl = bool(p.hndl);
    if (hndl !== undefined) input.hndl = hndl;
    const cc = str(p.codeContext);
    if (cc) {
      const c = cc.toLowerCase();
      const v = CODE_CONTEXTS.includes(c) ? c : CONTEXT_ALIASES[c];
      if (v) input.context = v; else errors.push(`codeContext "${cc}" is not one of ${CODE_CONTEXTS.join(', ')}`);
    }
  }
  if (name === 'listFindings' || name === 'migrationPlan') {
    const limit = int(p.limit);
    if (Number.isNaN(limit)) errors.push('limit must be a whole number');
    else if (limit !== undefined) input.limit = limit;
  }
  if (name === 'migrationPlan') {
    const wave = int(p.wave);
    if (Number.isNaN(wave) || (wave !== undefined && wave !== 0 && ![1, 2, 3].includes(wave))) errors.push('wave must be 1, 2 or 3 (omit it for all waves)');
    else if (wave) input.wave = wave;
  }
  if (name === 'explainFinding') {
    const id = str(p.findingId ?? p.id);
    if (!id) errors.push('findingId is required; get ids from List findings or Scan summary');
    else input.findingId = id.replace(/^\[|\]$/g, '');
  }
  if (name === 'checkSnippet') {
    if (typeof p.code !== 'string' || !p.code.trim()) errors.push('code is required: paste the snippet to check');
    else input.code = p.code;
    const language = str(p.language);
    const filename = str(p.filename);
    if (language) input.language = language;
    if (filename) input.filename = filename;
  }
  return errors.length ? { error: `Cannot run ${name}: ${errors.join('; ')}.` } : { input };
}

// ---------------------------------------------------------------------------------------------
// Handlers

function fit(result) {
  if (byteLen(result) <= MAX_RESPONSE_BYTES) return result;
  return { text: result.text, data: { truncated: true, note: 'Structured data omitted: response too large. Narrow the request.' } };
}

function prettyRepos(result) {
  // Show `ws/slug` to people; ids in `data` stay as stored.
  if (!result || typeof result.text !== 'string') return result;
  const ids = new Set([...(result.data && result.data.repos) || [], result.data && result.data.repo].filter((r) => typeof r === 'string' && r.includes(':')));
  let text = result.text;
  for (const id of ids) text = text.split(id).join(display(id));
  return { ...result, text };
}

/**
 * Builds the five handlers around a KVS getter. Production uses `@forge/kvs`; tests inject a fake.
 * @param {{ getKvs?: () => Promise<{get(key: string): Promise<any>}>, keys?: object, log?: Pick<Console,'error'> }} [opts]
 */
export function createHandlers(opts = {}) {
  const getKvs = opts.getKvs || defaultKvs;
  const keys = opts.keys || DEFAULT_KEYS;
  const log = opts.log || console;

  const make = (name) => async (payload = {}) => {
    try {
      const adapted = adaptInput(name, payload);
      if (adapted.error) return { text: adapted.error, data: { ok: false, error: adapted.error } };
      const input = adapted.input;
      if (name === 'checkSnippet') return fit(await TOOLS.checkSnippet(input, {}));
      const store = kvsStore(await getKvs());
      if (input.repo) {
        const r = await resolveRepo(store, input.repo, keys);
        if (r.error) return { text: r.error, data: { ok: false, error: r.error } };
        input.repo = r.repo;
      }
      return fit(prettyRepos(await TOOLS[name](input, { store, keys })));
    } catch (err) {
      // Never log the payload: checkSnippet code and repo contents stay out of logs.
      log.error(`[pq-ready] ${name} failed: ${err && err.message}`);
      const reason = err instanceof StoreError ? err.message : 'stored scans could not be read';
      return { text: `PQ Ready could not answer that right now: ${reason}. Try again in a minute, or rescan the repo from the PQ Ready project page.`, data: { ok: false, error: reason } };
    }
  };

  return Object.fromEntries(Object.keys(TOOLS).map((name) => [name, make(name)]));
}

async function defaultKvs() {
  const mod = await import('@forge/kvs');
  return mod.kvs;
}

const handlers = createHandlers();

/** Forge function handlers: manifest `handler: rovo/forge.<name>`. */
export const scanSummary = handlers.scanSummary;
export const listFindings = handlers.listFindings;
export const explainFinding = handlers.explainFinding;
export const migrationPlan = handlers.migrationPlan;
export const checkSnippet = handlers.checkSnippet;

/**
 * Flat manifest inputs per tool, derived from TOOL_SCHEMAS (Forge allows only string, integer,
 * number and boolean). docs/rovo-manifest-fragment.yml mirrors this; a test keeps them in sync.
 */
export const ACTION_INPUTS = {
  scanSummary: { repo: 'string' },
  listFindings: { repo: 'string', severity: 'string', primitive: 'string', path: 'string', hndl: 'boolean', codeContext: 'string', limit: 'integer' },
  explainFinding: { repo: 'string', findingId: 'string' },
  migrationPlan: { repo: 'string', wave: 'integer', limit: 'integer' },
  checkSnippet: { code: 'string', language: 'string', filename: 'string' },
};
export { TOOL_SCHEMAS };
