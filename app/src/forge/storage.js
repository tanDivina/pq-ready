// Storage layer over a KVS-like backend. Pure: the backend is injected (Forge `kvs` in production,
// an in-memory fake in tests and scripts/smoke.js).
//
// Reads go through `kvsStore` from app/src/rovo/forge.js so chunked scans and plans are reassembled
// the same way for the UI and for Rovo. Writes split big records (parts first, header last) under a
// new parts version, then delete the previous version's parts, so a reader never combines an old
// header with new parts. Every value is checked against the 240 KiB KVS limit before it is written.

import { kvsStore, splitScanForStorage, splitPlanForStorage, partKey, KVS_MAX_BYTES } from '../rovo/forge.js';
import { KEYS, UserError } from './keys.js';

const MAX_PARTS_TO_CLEAN = 256;
/** Skipped files kept in a stored scan; the rest are counted per reason in `skippedByReason`. */
export const MAX_SKIPPED_STORED = 200;

const byteLen = (v) => Buffer.byteLength(JSON.stringify(v), 'utf8');

/** Caps `scan.skipped` to the first entries and adds counts per reason. Pure, idempotent. */
export function compactSkipped(scan, max = MAX_SKIPPED_STORED) {
  const all = scan.skipped || [];
  const byReason = { ...(scan.skippedByReason || {}) };
  if (!scan.skippedByReason) for (const s of all) byReason[s.reason] = (byReason[s.reason] || 0) + 1;
  return {
    ...scan,
    skipped: all.slice(0, max),
    skippedByReason: byReason,
    skippedListTruncated: !!scan.skippedListTruncated || all.length > max,
  };
}

/** Small per-repo record for the portfolio page, so it never reassembles whole scans. */
export function scanSummaryRecord(scan) {
  const meta = scan.meta || {};
  return {
    summary: scan.summary,
    pqProduction: (scan.pqSignals || []).filter((p) => p.context === 'production').length,
    meta: { scannedAt: meta.scannedAt || null, commit: meta.commit || null },
  };
}

/**
 * @param {{get(k:string):Promise<any>, set(k:string,v:any):Promise<void>, delete(k:string):Promise<void>,
 *          getSecret?(k:string):Promise<any>, setSecret?(k:string,v:any):Promise<void>, deleteSecret?(k:string):Promise<void>}} backend
 */
export function createStorage(backend) {
  const reader = kvsStore(backend);

  async function set(key, value) {
    const n = byteLen(value);
    if (n > KVS_MAX_BYTES) {
      throw new UserError(`A result record is ${Math.round(n / 1024)} KB, over the 240 KB storage limit. Lower the file limit in PQ Ready settings and scan again.`, 'too-big');
    }
    await backend.set(key, value);
  }

  /** Writes a record as `header` (+ versioned parts) and removes the parts of the previous version. */
  async function writeChunked(key, split, partsField) {
    const previous = await backend.get(key);
    const oldParts = previous && Number.isInteger(previous[partsField]) ? previous[partsField] : 0;
    const oldVersion = previous && Number.isInteger(previous.partsVersion) ? previous.partsVersion : 0;
    const { header, parts } = split;
    const version = oldVersion + 1;
    if (parts.length) {
      if (byteLen(header) > KVS_MAX_BYTES) {
        throw new UserError(`The scan header is ${Math.round(byteLen(header) / 1024)} KB, over the 240 KB storage limit. Lower the file limit in PQ Ready settings and scan again.`, 'too-big');
      }
      for (let i = 0; i < parts.length; i++) await set(partKey(key, i, version), parts[i]);
      await set(key, { ...header, partsVersion: version });
    } else {
      await set(key, header);
    }
    for (let i = 0; i < Math.min(oldParts, MAX_PARTS_TO_CLEAN); i++) await backend.delete(partKey(key, i, oldVersion || undefined));
    return { parts: parts.length };
  }

  async function writeScan(repoId, scan) {
    const compact = compactSkipped(scan);
    const r = await writeChunked(KEYS.latest(repoId), splitScanForStorage(compact), 'findingsParts');
    await set(KEYS.summary(repoId), scanSummaryRecord(compact));
    return r;
  }

  async function writePlan(repoId, plan) {
    return writeChunked(KEYS.plan(repoId), splitPlanForStorage(plan), 'planParts');
  }

  async function appendToIndex(repoId) {
    const index = ((await backend.get(KEYS.index)) || []).filter((r) => r !== repoId);
    index.push(repoId); // writers APPEND: the last entry is the newest (SPEC contract notes)
    await set(KEYS.index, index);
    return index;
  }

  return {
    /** The `ctx.store` shape the agent tools expect (get only, chunk-aware). */
    reader,
    get: (k) => reader.get(k),
    set,
    delete: (k) => backend.delete(k),
    getScan: (repoId) => reader.get(KEYS.latest(repoId)),
    /** Portfolio row data without reassembling the scan: the summary record, or the bare header. */
    async getScanSummary(repoId) {
      const rec = await backend.get(KEYS.summary(repoId));
      if (rec) return rec;
      const header = await backend.get(KEYS.latest(repoId));
      return header ? scanSummaryRecord(header) : null;
    },
    getPlan: (repoId) => reader.get(KEYS.plan(repoId)),
    getIndex: async () => (await backend.get(KEYS.index)) || [],
    getJob: (repoId) => backend.get(KEYS.job(repoId)),
    setJob: (repoId, job) => set(KEYS.job(repoId), job),
    async patchJob(repoId, patch) {
      const job = { ...((await backend.get(KEYS.job(repoId))) || {}), ...patch };
      await set(KEYS.job(repoId), job);
      return job;
    },
    getSettings: async () => (await backend.get(KEYS.settings)) || {},
    setSettings: (s) => set(KEYS.settings, s),
    getJiraMap: async (repoId, projectKey) => (await backend.get(KEYS.jira(repoId, projectKey))) || { epics: {}, items: {} },
    setJiraMap: (repoId, projectKey, map) => set(KEYS.jira(repoId, projectKey), map),
    /** Best-effort lock so two people syncing the same plan at once do not both create issues. */
    async acquireLock(name, ms, now = Date.now()) {
      const key = KEYS.lock(name);
      const held = await backend.get(key);
      if (held && held.until > now) return false;
      await set(key, { until: now + ms });
      return true;
    },
    releaseLock: (name) => backend.delete(KEYS.lock(name)),
    getSecret: () => (backend.getSecret ? backend.getSecret(KEYS.secret) : undefined),
    setSecret: (v) => backend.setSecret(KEYS.secret, v),
    deleteSecret: () => backend.deleteSecret(KEYS.secret),
    writeScan,
    writePlan,
    appendToIndex,
    /**
     * Deletes every stored result (scans, plans, Jira mappings, jobs, locks, the repo index) and keeps
     * the settings record and the saved token. Returns how many records were deleted.
     */
    async deleteAllResults() {
      if (typeof backend.listKeys !== 'function') throw new Error('storage backend cannot list keys');
      const keys = (await backend.listKeys('pq:')).filter((k) => k !== KEYS.settings);
      for (const k of keys) await backend.delete(k);
      return keys.length;
    },
  };
}

/**
 * Forge KVS as a storage backend, with `listKeys(prefix)` paging through `kvs.query()`.
 * Secrets live in a separate store, so listing never returns the saved token.
 */
export function kvsBackend(kvs, WhereConditions) {
  return {
    get: (k) => kvs.get(k),
    set: (k, v) => kvs.set(k, v),
    delete: (k) => kvs.delete(k),
    getSecret: (k) => kvs.getSecret(k),
    setSecret: (k, v) => kvs.setSecret(k, v),
    deleteSecret: (k) => kvs.deleteSecret(k),
    async listKeys(prefix) {
      const keys = [];
      let cursor;
      for (let page = 0; page < 500; page++) {
        let q = kvs.query().where('key', WhereConditions.beginsWith(prefix)).limit(100);
        if (cursor) q = q.cursor(cursor);
        const r = await q.getMany();
        for (const item of r.results || []) keys.push(item.key);
        cursor = r.nextCursor;
        if (!cursor) break;
      }
      return keys;
    },
  };
}

/** In-memory backend with the Forge KVS method names. Used by tests and the smoke script. */
export function memoryBackend(initial = {}) {
  const data = new Map(Object.entries(initial));
  const secrets = new Map();
  const clone = (v) => (v === undefined ? undefined : structuredClone(v));
  return {
    data,
    secrets,
    async get(k) { return clone(data.get(k)); },
    async set(k, v) { assertKey(k); assertSize(k, v); data.set(k, clone(v)); },
    async delete(k) { data.delete(k); },
    async getSecret(k) { return clone(secrets.get(k)); },
    async setSecret(k, v) { assertKey(k); secrets.set(k, clone(v)); },
    async deleteSecret(k) { secrets.delete(k); },
    async listKeys(prefix) { return [...data.keys()].filter((k) => k.startsWith(prefix)); },
  };
}

/** Same limit as Forge KVS, so tests and the smoke run fail where production would. */
function assertSize(k, v) {
  const n = byteLen(v);
  if (n > KVS_MAX_BYTES) throw new Error(`KVS value for ${k} is ${n} bytes, over the ${KVS_MAX_BYTES} byte limit`);
}

function assertKey(k) {
  if (!/^(?!\s+$)[a-zA-Z0-9:._\s\-#]+$/.test(k) || k.length > 500) throw new Error(`invalid KVS key: ${k}`);
}
