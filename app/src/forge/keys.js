// KVS keys for the Forge app. Scan, plan and index keys come from app/src/rovo/store.js so the
// resolver, the scan worker and the Rovo actions always read and write the same records.
// KVS keys may not contain `/`, so every repoId is `workspace:repoSlug` (see docs/ARCHITECTURE.md).

import { DEFAULT_KEYS } from '../rovo/store.js';
import { normalizeRepoId, display, KVS_KEY_RE } from '../rovo/forge.js';

export { normalizeRepoId, display, KVS_KEY_RE };

export const KEYS = {
  ...DEFAULT_KEYS,
  job: (repoId) => `pq:job:${repoId}`,
  jira: (repoId, projectKey) => `pq:jira:${repoId}:${projectKey}`,
  summary: (repoId) => `pq:summary:${repoId}`,
  lock: (name) => `pq:lock:${name}`,
  settings: 'pq:settings',
  secret: 'pq:secret:bitbucket',
};

/**
 * Parses what a person types into `{ repoId, workspace, slug, display }`.
 * Accepts `ws/slug`, `ws:slug` and bitbucket.org URLs. Throws a readable error otherwise.
 */
export function parseRepo(raw) {
  const repoId = normalizeRepoId(raw);
  const [workspace, slug] = repoId.split(':');
  if (!workspace || !slug) throw new UserError('Enter a Bitbucket repository as workspace/repo, for example acme/payments-api.');
  if (!/^[A-Za-z0-9_.-]+$/.test(workspace) || !/^[A-Za-z0-9_.-]+$/.test(slug)) {
    throw new UserError(`"${raw}" is not a valid Bitbucket repository name. Use workspace/repo.`);
  }
  return { repoId: `${workspace}:${slug}`, workspace, slug, display: `${workspace}/${slug}` };
}

/** Errors whose message is safe and useful to show to the person who clicked. */
export class UserError extends Error {
  constructor(message, code) {
    super(message);
    this.name = 'UserError';
    this.code = code;
  }
}
