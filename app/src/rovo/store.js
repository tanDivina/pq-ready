// Storage adapter for the agent tools. Pure ESM, no platform imports.
//
// The tools never talk to a database directly. The caller passes a `store` with
// one async method, `get(key)`, so the same tools run on any host (an MCP server,
// a CLI, a Forge resolver, a test). Keys below are PROVISIONAL: docs/ARCHITECTURE.md
// did not exist when this was written, so the app layer must confirm or override them
// (pass `keys` to any tool to override).

export const DEFAULT_KEYS = {
  /** List of scanned repos: string[] */
  index: 'pq:scans:index',
  /** Latest scan result for one repo: the full scanFiles() result */
  latest: (repo) => `pq:scan:${repo}:latest`,
  /** Optional stored migration plan for one repo: buildMigrationPlan() result */
  plan: (repo) => `pq:plan:${repo}:latest`,
};

/** In-memory store, for tests and local runs. */
export function memoryStore(initial = {}) {
  const data = new Map(Object.entries(initial));
  return {
    async get(key) { return data.has(key) ? structuredClone(data.get(key)) : undefined; },
    async set(key, value) { data.set(key, structuredClone(value)); },
  };
}

/**
 * Loads the latest scan. With no repo, picks the most recently indexed repo that has a stored
 * scan, and says so in `note`. Index order contract: writers APPEND, so the last entry is the
 * newest (see SPEC.md).
 * @returns {Promise<{repo: string|null, scan: object|null, repos: string[], note?: string}>}
 */
export async function loadScan(store, repo, keys = DEFAULT_KEYS) {
  if (!store || typeof store.get !== 'function') throw new Error('store with an async get(key) is required');
  const repos = (await store.get(keys.index)) || [];
  if (repo) {
    const scan = (await store.get(keys.latest(repo))) || null;
    return { repo, scan, repos };
  }
  if (repos.length === 0) return { repo: null, scan: null, repos };
  for (let i = repos.length - 1; i >= 0; i--) {
    const chosen = repos[i];
    const scan = (await store.get(keys.latest(chosen))) || null;
    if (!scan && i > 0) continue;
    const others = repos.filter((r) => r !== chosen);
    const note = repos.length > 1 ? `No repo given, so this uses ${chosen} (most recently indexed). Also scanned: ${others.join(', ')}.` : undefined;
    return { repo: chosen, scan, repos, note };
  }
  return { repo: null, scan: null, repos };
}
