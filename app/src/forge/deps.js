// Real Forge dependencies for the service. Only this file, resolver.js and consumer.js import
// Forge packages, so everything else runs in plain Node (tests, scripts/smoke.js).

import apiModule, { fetch, assumeTrustedRoute } from '@forge/api';

// @forge/api is CommonJS. With "type": "module" the default import is the whole exports
// object, so take its .default when there is one.
const api = apiModule.default ?? apiModule;
import { kvs, WhereConditions } from '@forge/kvs';
import { Queue } from '@forge/events';
import { createStorage, kvsBackend } from './storage.js';

export const QUEUE_KEY = 'pq-scan-queue';

async function asJson(res) {
  const text = await res.text();
  if (!text) return null;
  try { return JSON.parse(text); } catch { return { raw: text.slice(0, 500) }; }
}

/** Jira REST as the user who clicked (issues are attributed to them and respect their permissions). */
export function jiraAsUser() {
  return async (method, path, body) => {
    const res = await api.asUser().requestJira(assumeTrustedRoute(path), {
      method,
      headers: { Accept: 'application/json', ...(body ? { 'Content-Type': 'application/json' } : {}) },
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
    return { ok: res.ok, status: res.status, data: await asJson(res) };
  };
}

export async function isSiteAdmin() {
  const res = await api.asUser().requestJira(assumeTrustedRoute('/rest/api/3/mypermissions?permissions=ADMINISTER'), { headers: { Accept: 'application/json' } });
  if (!res.ok) return false;
  const data = await res.json();
  return !!(data && data.permissions && data.permissions.ADMINISTER && data.permissions.ADMINISTER.havePermission);
}

export function forgeDeps() {
  const queue = new Queue({ key: QUEUE_KEY });
  return {
    storage: createStorage(kvsBackend(kvs, WhereConditions)),
    enqueue: async (body) => queue.push({ body }),
    jira: jiraAsUser(),
    isAdmin: isSiteAdmin,
    fetch: (url, init) => fetch(url, init),
    // BB_DEMO_TOKEN: encrypted Forge variable (forge variables set --encrypt), read-only token for the
    // public demo repo. PQ_DEMO_REPO: plain variable, workspace/repo of the demo repo.
    env: { BB_DEMO_TOKEN: process.env.BB_DEMO_TOKEN || '', PQ_DEMO_REPO: process.env.PQ_DEMO_REPO || '' },
    now: () => new Date(),
    log: console,
  };
}
