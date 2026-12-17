// In-memory fakes for the Forge layer: a Bitbucket Cloud server backed by local files, a Jira REST
// fake, a queue and KVS. Used by scripts/smoke.js and test/forge-*.test.js. Nothing here is shipped
// as product data: these fakes only stand in for the network in local runs.

import { gzipSync } from 'node:zlib';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { writeTar } from '../src/forge/tar.js';
import { createStorage, memoryBackend } from '../src/forge/storage.js';

export function readTree(dir, exclude = () => false) {
  const out = [];
  (function walk(d) {
    for (const name of readdirSync(d)) {
      const p = join(d, name);
      if (statSync(p).isDirectory()) walk(p);
      else {
        const rel = relative(dir, p).split('\\').join('/');
        if (!exclude(rel)) out.push({ path: rel, content: readFileSync(p) });
      }
    }
  })(dir);
  return out;
}

function response(status, body, headers = {}) {
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body));
  const h = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), String(v)]));
  return {
    ok: status >= 200 && status < 300, status,
    headers: { get: (k) => h[k.toLowerCase()] ?? null },
    async json() { return JSON.parse(buf.toString('utf8')); },
    async text() { return buf.toString('utf8'); },
    async arrayBuffer() { return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length); },
  };
}

/**
 * Fake Bitbucket. `commits` maps a commit hash to its files ({path, content: Buffer}).
 * Options: archive (serve /get/*.tar.gz), requireToken (401 without Authorization), pullRequests.
 */
export function fakeBitbucket({ ws, slug, branch = 'main', commits, head, archive = true, requireToken = null, pullRequests = {}, isPrivate = false }) {
  const calls = [];
  const repoBase = `https://api.bitbucket.org/2.0/repositories/${ws}/${slug}`;
  const fetch = async (url, init = {}) => {
    calls.push(url);
    const auth = init.headers && init.headers.Authorization;
    if (requireToken && auth !== `Bearer ${requireToken}`) return response(401, { type: 'error', error: { message: 'Unauthorized' } });
    const u = new URL(url);
    if (u.host === 'bitbucket.org') {
      const m = u.pathname.match(new RegExp(`^/${ws}/${slug}/get/([^/]+)\\.tar\\.gz$`));
      if (!m || !archive || !commits[m[1]]) return response(404, 'not found');
      const gz = gzipSync(writeTar(commits[m[1]], `${ws}-${slug}-${m[1].slice(0, 12)}`));
      return response(200, gz, { 'content-type': 'application/x-tar-gz', 'content-length': gz.length });
    }
    if (!url.startsWith(repoBase)) return response(404, { error: { message: 'no such repo' } });
    const rest = url.slice(repoBase.length).split('?')[0];
    if (rest === '') return response(200, { full_name: `${ws}/${slug}`, is_private: isPrivate, size: 1, mainbranch: { name: branch }, links: { html: { href: `https://bitbucket.org/${ws}/${slug}` } } });
    let m = rest.match(/^\/commit\/(.+)$/);
    if (m) {
      const ref = decodeURIComponent(m[1]);
      const hash = ref === branch || ref === 'HEAD' ? head : commits[ref] ? ref : null;
      return hash ? response(200, { hash, date: '2026-12-10T12:00:00+00:00', message: 'Demo commit' }) : response(404, { error: { message: 'Commit not found' } });
    }
    m = rest.match(/^\/pullrequests\/(\d+)(\/diffstat)?$/);
    if (m) {
      const pr = pullRequests[m[1]];
      if (!pr) return response(404, {});
      if (m[2]) return response(200, { values: pr.diffstat, next: null });
      return response(200, {
        id: Number(m[1]), title: pr.title, state: 'OPEN', author: { display_name: 'Demo author' },
        source: { branch: { name: pr.sourceBranch }, commit: { hash: pr.source } },
        destination: { branch: { name: branch }, commit: { hash: pr.destination } },
        links: { html: { href: `https://bitbucket.org/${ws}/${slug}/pull-requests/${m[1]}` } },
      });
    }
    m = rest.match(/^\/src\/([^/]+)\/(.*)$/);
    if (m) {
      const files = commits[decodeURIComponent(m[1])];
      if (!files) return response(404, {});
      const p = m[2].split('/').map(decodeURIComponent).join('/');
      if (p === '' || p.endsWith('/')) {
        // Directory listing (recursive with max_depth, as Bitbucket does breadth first).
        const dir = p.replace(/\/$/, '');
        const depth = Number(new URL(url).searchParams.get('max_depth') || 1);
        const values = [];
        const dirs = new Set();
        for (const f of files) {
          if (dir && !f.path.startsWith(dir + '/')) continue;
          const relParts = (dir ? f.path.slice(dir.length + 1) : f.path).split('/');
          if (relParts.length <= depth) values.push({ type: 'commit_file', path: f.path, size: f.content.length });
          for (let i = 1; i < relParts.length && i <= depth; i++) dirs.add((dir ? dir + '/' : '') + relParts.slice(0, i).join('/'));
        }
        for (const d of dirs) values.push({ type: 'commit_directory', path: d });
        return response(200, { values, next: null });
      }
      const f = files.find((x) => x.path === p);
      return f ? response(200, f.content) : response(404, {});
    }
    return response(404, {});
  };
  return { fetch, calls };
}

/**
 * Fake Jira REST: createmeta, bulk create, JQL search by label, GET and PUT issue.
 * `staleSearch: true` makes the JQL search return nothing, like an index that has not caught up yet.
 */
export function fakeJira({ projectKey = 'PAY', withEpic = true, parentRejected = false, staleSearch = false } = {}) {
  const issues = new Map();
  let seq = 0;
  const calls = [];
  const types = [
    ...(withEpic ? [{ id: '10000', name: 'Epic', hierarchyLevel: 1, subtask: false }] : []),
    { id: '10001', name: 'Task', hierarchyLevel: 0, subtask: false },
    { id: '10002', name: 'Story', hierarchyLevel: 0, subtask: false },
    { id: '10003', name: 'Subtask', hierarchyLevel: -1, subtask: true },
  ];
  const ok = (data, status = 200) => ({ ok: true, status, data });
  const jira = async (method, path, body) => {
    calls.push(`${method} ${path.split('?')[0]}`);
    if (method === 'GET' && path.startsWith(`/rest/api/3/issue/createmeta/${projectKey}/issuetypes/`)) {
      return ok({ fields: [{ fieldId: 'summary' }, { fieldId: 'description' }, { fieldId: 'labels' }, ...(withEpic ? [{ fieldId: 'parent' }] : []), { fieldId: 'priority', allowedValues: ['Highest', 'High', 'Medium', 'Low', 'Lowest'].map((name) => ({ name })) }] });
    }
    if (method === 'GET' && path.startsWith(`/rest/api/3/issue/createmeta/${projectKey}/issuetypes`)) return ok({ issueTypes: types });
    if (method === 'GET' && path.startsWith('/rest/api/3/issue/createmeta/')) return { ok: false, status: 404, data: { errorMessages: ['No project could be found'] } };
    if (method === 'POST' && path === '/rest/api/3/issue/bulk') {
      const created = [];
      const errors = [];
      body.issueUpdates.forEach((u, i) => {
        if (parentRejected && u.fields.parent) { errors.push({ failedElementNumber: i, elementErrors: { errors: { parent: 'Field parent cannot be set' } } }); return; }
        const key = `${projectKey}-${++seq}`;
        issues.set(key, { key, fields: { ...u.fields, status: { name: 'To Do' } } });
        created.push({ id: String(seq), key });
      });
      return ok({ issues: created, errors }, 201);
    }
    if (method === 'POST' && path === '/rest/api/3/search/jql') {
      const label = /labels = "([^"]+)"/.exec(body.jql)[1];
      const hits = fake.staleSearch ? [] : [...issues.values()].filter((i) => (i.fields.labels || []).includes(label));
      return ok({ issues: hits.map((i) => ({ key: i.key, fields: { labels: i.fields.labels, summary: i.fields.summary, status: i.fields.status } })), isLast: true });
    }
    let m = path.match(/^\/rest\/api\/3\/issue\/([A-Z]+-\d+)/);
    if (m && method === 'GET') {
      const i = issues.get(m[1]);
      return i ? ok({ key: i.key, fields: { labels: i.fields.labels } }) : { ok: false, status: 404, data: { errorMessages: ['Issue does not exist or you do not have permission to see it.'] } };
    }
    if (m && method === 'PUT') {
      const i = issues.get(m[1]);
      if (!i) return { ok: false, status: 404, data: { errorMessages: ['Issue does not exist'] } };
      Object.assign(i.fields, body.fields);
      for (const op of (body.update && body.update.labels) || []) if (op.add && !i.fields.labels.includes(op.add)) i.fields.labels.push(op.add);
      return { ok: true, status: 204, data: null };
    }
    return { ok: false, status: 404, data: { errorMessages: [`fake jira: no route ${method} ${path}`] } };
  };
  const fake = { jira, issues, calls, staleSearch };
  return fake;
}

/** Deps for createService with everything faked. The queue runs jobs when `drain()` is called. */
export function fakeDeps({ fetch, jira, admin = true, env = {}, backend = memoryBackend() }) {
  const pending = [];
  let n = 0;
  const storage = createStorage(backend);
  return {
    backend,
    pending,
    deps: {
      storage,
      enqueue: async (body) => { const jobId = `job-${++n}`; pending.push({ body, jobId }); return { jobId }; },
      jira,
      isAdmin: async () => admin,
      fetch,
      env,
      now: () => new Date(),
      log: { error: () => {}, log: () => {} },
    },
  };
}
