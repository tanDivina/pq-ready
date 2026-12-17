// Bitbucket Cloud client for the Jira app. Plain HTTPS (Forge `fetch` with egress to api.bitbucket.org
// and bitbucket.org), because a Jira Forge app cannot use requestBitbucket (docs/ARCHITECTURE.md).
// Pure: `fetch` and the credential are injected. The token is only ever placed in the Authorization
// header; it never appears in errors, logs or return values.

import { readTarGz } from './tar.js';
import { UserError } from './keys.js';

export const API = 'https://api.bitbucket.org/2.0';
export const WEB = 'https://bitbucket.org';

const SKIP_EXT = new Set([
  'png', 'jpg', 'jpeg', 'gif', 'webp', 'ico', 'bmp', 'tiff', 'psd', 'pdf', 'zip', 'gz', 'tgz', 'bz2', 'xz', '7z',
  'rar', 'tar', 'jar', 'war', 'ear', 'class', 'so', 'dylib', 'dll', 'exe', 'bin', 'o', 'a', 'lib', 'obj', 'woff',
  'woff2', 'ttf', 'otf', 'eot', 'mp3', 'mp4', 'mov', 'avi', 'webm', 'wav', 'ogg', 'flac', 'pyc', 'pyo', 'wasm',
  'node', 'sqlite', 'db', 'parquet', 'avro', 'lockb', 'svg',
]);
/** Binary files the scanner flags by path (key stores, DER certificates). Passed through as latin1. */
const PATH_FLAGGED_EXT = new Set(['p12', 'pfx', 'jks', 'keystore', 'bks', 'p8', 'der', 'cer']);

export const LIMITS = {
  maxFileBytes: 512 * 1024,
  maxArchiveBytes: 25 * 1024 * 1024,
  maxFiles: 1200,
  concurrency: 8,
  /**
   * Request budget for the per-file tree fallback. Bitbucket Cloud limits repository data reads per
   * hour (60 anonymous; about 1,000 per hour per user with a token on standard plans), so the tree
   * walk refuses or narrows itself instead of failing halfway on HTTP 429.
   */
  treeBudgetAnonymous: 50,
  treeBudgetToken: 500,
  /** Retries after HTTP 429 when Retry-After is short (seconds). */
  maxRetries: 2,
  maxRetryWaitSeconds: 10,
};

const ext = (p) => {
  const b = p.slice(p.lastIndexOf('/') + 1).toLowerCase();
  const i = b.lastIndexOf('.');
  return i > 0 ? b.slice(i + 1) : '';
};

/** True when a path is worth downloading for the scanner. */
export function wantPath(path) {
  if (/(^|\/)\.git\//.test(path)) return false;
  return !SKIP_EXT.has(ext(path));
}

export function decode(path, buf) {
  if (PATH_FLAGGED_EXT.has(ext(path))) return buf.toString('latin1');
  return buf.toString('utf8');
}

export function authHeader(cred) {
  if (!cred || !cred.token) return undefined;
  if (cred.kind === 'api-token') {
    if (!cred.email) return undefined;
    return 'Basic ' + Buffer.from(`${cred.email}:${cred.token}`).toString('base64');
  }
  return `Bearer ${cred.token}`;
}

/**
 * @param {{ fetch: (url: string, init?: object) => Promise<any>, credential?: {kind: string, token: string, email?: string},
 *           credentialSource?: string, limits?: Partial<typeof LIMITS> }} deps
 */
export function createBitbucketClient(deps) {
  const doFetch = deps.fetch;
  const auth = authHeader(deps.credential);
  const limits = { ...LIMITS, ...(deps.limits || {}) };
  const sleep = deps.sleep || ((ms) => new Promise((r) => setTimeout(r, ms)));
  let requests = 0;

  async function request(url, { accept = 'application/json', allow404 = false } = {}) {
    const headers = { Accept: accept };
    if (auth) headers.Authorization = auth;
    for (let attempt = 0; ; attempt++) {
      requests++;
      let res;
      try {
        res = await doFetch(url, { method: 'GET', headers, redirect: 'follow' });
      } catch (err) {
        throw new UserError(`Could not reach Bitbucket (${err && err.code ? err.code : 'network error'}). Try again in a minute.`, 'network');
      }
      if (res.status === 404 && allow404) return null;
      if (res.status === 429 && attempt < limits.maxRetries) {
        // Honor a short Retry-After; a long one (the hourly limit) fails right away with a clear message.
        const raw = res.headers && res.headers.get ? res.headers.get('retry-after') : null;
        const wait = raw === null || raw === '' ? 2 * (attempt + 1) : Number(raw);
        if (Number.isFinite(wait) && wait >= 0 && wait <= limits.maxRetryWaitSeconds) { await sleep(wait * 1000); continue; }
      }
      if (!res.ok) throw statusError(res, url);
      return res;
    }
  }

  function statusError(res, url) {
    const s = res.status;
    const where = url.includes('/pullrequests/') ? 'pull request' : 'repository';
    if (s === 401 || s === 403) {
      return new UserError(auth
        ? `Bitbucket refused the saved token (HTTP ${s}). Check that it has repository read access to this ${where}.`
        : `This ${where} is private or needs a token (HTTP ${s}). A Jira admin can add a Bitbucket token in PQ Ready settings.`, 'auth');
    }
    if (s === 404) return new UserError(auth ? `Bitbucket ${where} not found, or the saved token cannot see it. Check the workspace and repository name.` : `Bitbucket ${where} not found. Check the workspace and repository name; if it is private, a Jira admin can add a token in PQ Ready settings.`, 'not-found');
    if (s === 429) {
      const retry = res.headers && res.headers.get ? res.headers.get('retry-after') : null;
      return new UserError(`Bitbucket rate limit reached${retry ? `; retry after ${retry} seconds` : ''}. Anonymous access is limited to 60 requests per hour; adding a token raises the limit.`, 'rate-limit');
    }
    if (s === 555) return new UserError('Bitbucket timed out listing the file tree (HTTP 555).', 'tree-timeout');
    return new UserError(`Bitbucket returned HTTP ${s}.`, 'http');
  }

  const repoPath = (ws, slug) => `${API}/repositories/${encodeURIComponent(ws)}/${encodeURIComponent(slug)}`;
  const enc = (p) => p.split('/').map(encodeURIComponent).join('/');

  async function getRepo(ws, slug) {
    const r = await (await request(repoPath(ws, slug))).json();
    return {
      fullName: r.full_name,
      isPrivate: !!r.is_private,
      size: r.size,
      mainBranch: r.mainbranch && r.mainbranch.name,
      htmlUrl: (r.links && r.links.html && r.links.html.href) || `${WEB}/${ws}/${slug}`,
    };
  }

  async function resolveCommit(ws, slug, ref) {
    const c = await (await request(`${repoPath(ws, slug)}/commit/${encodeURIComponent(ref)}`)).json();
    return { hash: c.hash, date: c.date, message: (c.message || '').split('\n')[0].slice(0, 200) };
  }

  /**
   * Whole repo at one commit: archive first, paged tree walk as fallback.
   * `onPhase(text)` is called when the slower tree method takes over, so the job can say so.
   */
  async function fetchFiles(ws, slug, commit, { onPhase } = {}) {
    try {
      const out = await fetchArchive(ws, slug, commit);
      return { ...out, method: 'archive', requests };
    } catch (err) {
      // The repo itself was already resolved, so any archive failure (404, auth, size, gzip) falls
      // back to the paged tree walk, which uses the documented REST API.
      if (onPhase) await onPhase('Archive download unavailable; reading files one by one (slower)');
      const out = await fetchByTree(ws, slug, commit);
      return { ...out, method: 'tree', archiveError: err.message, requests };
    }
  }

  async function fetchArchive(ws, slug, commit) {
    const res = await request(`${WEB}/${encodeURIComponent(ws)}/${encodeURIComponent(slug)}/get/${encodeURIComponent(commit)}.tar.gz`, { accept: 'application/x-tar-gz, application/octet-stream, */*' });
    const len = Number(res.headers && res.headers.get ? res.headers.get('content-length') : 0);
    if (len && len > limits.maxArchiveBytes) throw new UserError(`Archive is ${Math.round(len / 1048576)} MB, over the ${limits.maxArchiveBytes / 1048576} MB limit.`, 'too-big');
    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.length > limits.maxArchiveBytes) throw new UserError('Archive over the size limit.', 'too-big');
    const { files: raw, skipped } = readTarGz(buf, { maxFileBytes: limits.maxFileBytes, accept: (p) => wantPath(p) });
    const files = [];
    for (const f of raw) {
      if (files.length >= limits.maxFiles) { skipped.push({ path: f.path, reason: `over the ${limits.maxFiles} file limit per scan` }); continue; }
      files.push({ path: f.path, content: decode(f.path, f.data) });
    }
    return { files, skipped };
  }

  async function listTree(ws, slug, commit) {
    const entries = [];
    const skipped = [];
    // max_depth too large returns HTTP 555; step down, then walk directories one level at a time.
    for (const depth of [10, 4]) {
      try {
        let url = `${repoPath(ws, slug)}/src/${encodeURIComponent(commit)}/?max_depth=${depth}&pagelen=100`;
        const seen = [];
        while (url) {
          const page = await (await request(url)).json();
          for (const v of page.values || []) seen.push(v);
          url = page.next || null;
        }
        const files = seen.filter((v) => v.type === 'commit_file');
        const dirs = seen.filter((v) => v.type === 'commit_directory');
        // Directories at the depth limit come back without children; walk those level by level.
        const deep = dirs.filter((d) => d.path.split('/').length >= depth && !seen.some((v) => v.path.startsWith(d.path + '/')));
        for (const d of deep) await walkDir(ws, slug, commit, d.path, files);
        const byPath = new Map(files.map((f) => [f.path, f]));
        entries.push(...byPath.values());
        return { entries, skipped };
      } catch (err) {
        if (!(err instanceof UserError && err.code === 'tree-timeout')) throw err;
      }
    }
    await walkDir(ws, slug, commit, '', entries);
    return { entries, skipped };
  }

  async function walkDir(ws, slug, commit, dir, out) {
    const queue = [dir];
    while (queue.length) {
      const d = queue.shift();
      let url = `${repoPath(ws, slug)}/src/${encodeURIComponent(commit)}/${d ? enc(d) + '/' : ''}?pagelen=100`;
      while (url) {
        const page = await (await request(url)).json();
        for (const v of page.values || []) {
          if (v.type === 'commit_directory') queue.push(v.path);
          else if (v.type === 'commit_file') out.push(v);
        }
        url = page.next || null;
      }
    }
  }

  async function fetchByTree(ws, slug, commit) {
    const { entries, skipped } = await listTree(ws, slug, commit);
    const eligible = [];
    for (const e of entries) {
      if (!wantPath(e.path)) continue;
      if (e.size > limits.maxFileBytes) { skipped.push({ path: e.path, reason: `larger than ${Math.round(limits.maxFileBytes / 1024)} KB` }); continue; }
      eligible.push(e.path);
    }
    // One request per file: check the hourly budget before starting, never fail halfway on 429.
    const budget = auth ? limits.treeBudgetToken : limits.treeBudgetAnonymous;
    const room = budget - requests;
    if (!auth && eligible.length > room) {
      throw new UserError(`The archive download failed, and reading this repository file by file needs about ${eligible.length + requests} Bitbucket requests, over the anonymous limit of 60 per hour. A Jira admin can add a Bitbucket token in PQ Ready settings.`, 'rate-budget');
    }
    const cap = Math.max(0, Math.min(limits.maxFiles, room));
    if (cap < 1) throw new UserError('The archive download failed and the Bitbucket request budget for the file-by-file method is used up. Try again in an hour.', 'rate-budget');
    const wanted = eligible.slice(0, cap);
    const reason = cap < limits.maxFiles
      ? `over the ${cap} file limit of the file-by-file method (Bitbucket request budget)`
      : `over the ${limits.maxFiles} file limit per scan`;
    for (const path of eligible.slice(cap)) skipped.push({ path, reason });
    const files = await mapLimit(wanted, limits.concurrency, async (path) => {
      const content = await getFile(ws, slug, commit, path);
      return content === null ? null : { path, content };
    });
    return { files: files.filter(Boolean), skipped };
  }

  /** Raw file at a commit, or null when it does not exist there. */
  async function getFile(ws, slug, commit, path) {
    const res = await request(`${repoPath(ws, slug)}/src/${encodeURIComponent(commit)}/${enc(path)}`, { accept: '*/*', allow404: true });
    if (!res) return null;
    return decode(path, Buffer.from(await res.arrayBuffer()));
  }

  async function getPullRequest(ws, slug, id) {
    const pr = await (await request(`${repoPath(ws, slug)}/pullrequests/${Number(id)}`)).json();
    return {
      id: pr.id,
      title: pr.title,
      state: pr.state,
      author: pr.author && pr.author.display_name,
      sourceBranch: pr.source && pr.source.branch && pr.source.branch.name,
      sourceCommit: pr.source && pr.source.commit && pr.source.commit.hash,
      // Fork pull requests: the source commit lives in the fork, not in the destination repo.
      sourceRepo: (pr.source && pr.source.repository && pr.source.repository.full_name) || null,
      destinationBranch: pr.destination && pr.destination.branch && pr.destination.branch.name,
      destinationCommit: pr.destination && pr.destination.commit && pr.destination.commit.hash,
      htmlUrl: (pr.links && pr.links.html && pr.links.html.href) || `${WEB}/${ws}/${slug}/pull-requests/${id}`,
    };
  }

  /** Changed paths of a pull request: `[{ status, oldPath, newPath }]`. */
  async function getPullRequestDiffstat(ws, slug, id) {
    const out = [];
    let url = `${repoPath(ws, slug)}/pullrequests/${Number(id)}/diffstat?pagelen=100`;
    while (url) {
      const page = await (await request(url)).json();
      for (const v of page.values || []) out.push({ status: v.status, oldPath: v.old && v.old.path, newPath: v.new && v.new.path });
      url = page.next || null;
    }
    return out;
  }

  return {
    getRepo, resolveCommit, fetchFiles, fetchArchive, fetchByTree, getFile, getPullRequest, getPullRequestDiffstat,
    get requests() { return requests; },
    hasAuth: !!auth,
    credentialSource: auth ? deps.credentialSource || 'token' : 'anonymous',
  };
}

export async function mapLimit(items, limit, fn) {
  const out = new Array(items.length);
  let next = 0;
  async function worker() {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i], i);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return out;
}

/** Link to a file line on bitbucket.org. */
export function fileUrl(ws, slug, commit, path, line) {
  return `${WEB}/${ws}/${slug}/src/${commit || 'HEAD'}/${path.split('/').map(encodeURIComponent).join('/')}${line ? `#lines-${line}` : ''}`;
}
