// Resolver functions for the PQ Ready Jira app, as plain async functions over injected dependencies.
// app/src/forge/resolver.js wires them to @forge/resolver with real Forge APIs; scripts/smoke.js and
// the tests wire them to in-memory fakes. Names match docs/ARCHITECTURE.md "Resolver functions".

import { toCBOM } from '../scanner/index.js';
import { TOOLS } from '../rovo/index.js';
import { KEYS, parseRepo, display, UserError } from './keys.js';
import { buildDashboard, portfolioRow } from './dashboard.js';
import { createBitbucketClient, mapLimit } from './bitbucket.js';
import { runScanJob, TOOL_VERSION } from './scan-job.js';
import { previewSync, syncPlanToJira } from './jira.js';
import { evaluatePullRequest } from './pr-guard.js';

const STALE_MS = 16 * 60 * 1000; // consumer timeout is 900 s; a job older than this died
const MAX_PORTFOLIO = 100;

/**
 * @typedef {Object} Deps
 * @property {ReturnType<import('./storage.js').createStorage>} storage
 * @property {(body: object) => Promise<{jobId: string}>} enqueue      push a scan job to pq-scan-queue
 * @property {(method: string, path: string, body?: object) => Promise<{ok: boolean, status: number, data: any}>} jira  as the user
 * @property {() => Promise<boolean>} isAdmin
 * @property {(url: string, init?: object) => Promise<any>} fetch
 * @property {{ BB_DEMO_TOKEN?: string, PQ_DEMO_REPO?: string }} env
 * @property {() => Date} [now]
 * @property {Pick<Console,'error'|'log'>} [log]
 */

/**
 * Read the admin-saved Bitbucket secret. Only Bitbucket access tokens (Bearer) are supported.
 * Before Dec 2026 an admin could also save a personal Atlassian API token plus email; Marketplace
 * does not allow apps to hold Atlassian account credentials, so any such legacy secret is deleted
 * here on first read and the settings record is flagged so the admin sees a one-line notice.
 * Token values are never logged.
 */
export async function readSavedCredential(storage) {
  const secret = await storage.getSecret();
  if (!secret || !secret.token) return null;
  if (secret.kind === 'access-token' && !secret.email) return { kind: 'access-token', token: secret.token };
  await storage.deleteSecret();
  const s = await storage.getSettings();
  await storage.setSettings({ ...s, hasToken: false, tokenKind: null, tokenSavedAt: null, legacyTokenRemoved: true });
  return null;
}

/** Credential for a repo. Admin-saved secret first, then the demo token for the demo repo only. */
export async function credentialFor(deps, repoId) {
  const secret = await readSavedCredential(deps.storage);
  if (secret) return { credential: secret, source: 'saved token' };
  const demo = deps.env && deps.env.PQ_DEMO_REPO ? safeRepoId(deps.env.PQ_DEMO_REPO) : null;
  if (demo && demo === repoId && deps.env.BB_DEMO_TOKEN) return { credential: { kind: 'access-token', token: deps.env.BB_DEMO_TOKEN }, source: 'demo repo token' };
  return { credential: null, source: 'anonymous' };
}

function safeRepoId(raw) {
  try { return parseRepo(raw).repoId; } catch { return null; }
}

export async function bitbucketFor(deps, repoId) {
  const { credential, source } = await credentialFor(deps, repoId);
  const settings = await deps.storage.getSettings();
  return createBitbucketClient({
    fetch: source === 'demo repo token' ? demoFallbackFetch(deps.fetch) : deps.fetch, credential, credentialSource: source,
    limits: settings.maxFiles ? { maxFiles: Math.max(50, Math.min(1200, Number(settings.maxFiles))) } : undefined,
  });
}

/**
 * The demo repo is public; its token only raises the rate limit. If Bitbucket refuses the token
 * (expired or revoked), repeat the request without it, so "Scan the demo repository" keeps working.
 */
export function demoFallbackFetch(fetchFn) {
  return async (url, init = {}) => {
    const res = await fetchFn(url, init);
    if ((res.status === 401 || res.status === 403) && init.headers && init.headers.Authorization) {
      const { Authorization, ...headers } = init.headers;
      return fetchFn(url, { ...init, headers });
    }
    return res;
  };
}

async function requireAdmin(deps) {
  if (!(await deps.isAdmin())) throw new UserError('Only Jira administrators can change PQ Ready settings.', 'forbidden');
}

async function requireScan(deps, repoId) {
  const scan = await deps.storage.getScan(repoId);
  if (!scan) throw new UserError(`No scan stored for ${display(repoId)} yet. Run a scan first.`, 'no-scan');
  return scan;
}

function projectKeyOf(payload, context) {
  const k = (payload && payload.projectKey) || (context && context.extension && context.extension.project && context.extension.project.key);
  if (!k || !/^[A-Z][A-Z0-9_]{0,49}$/i.test(String(k))) throw new UserError('Open PQ Ready from a Jira project to create issues there.', 'no-project');
  return String(k).toUpperCase();
}

/**
 * The stored plan, optionally narrowed to one wave (1, 2 or 3) for the Rovo write action. The sync
 * only touches the waves it is given and keeps the stored mapping of the others.
 */
export function planForWave(plan, wave) {
  if (!plan) throw new UserError('No migration plan yet. Run a scan first.', 'no-scan');
  if (wave === undefined || wave === null || wave === '' || wave === 0) return plan;
  const n = Number(wave);
  if (![1, 2, 3].includes(n)) throw new UserError('wave must be 1, 2 or 3 (omit it for all waves).', 'bad-wave');
  const waves = plan.waves.filter((w) => w.wave === n);
  if (!waves.some((w) => w.items.length)) throw new UserError(`Wave ${n} of the migration plan has no items, so there is nothing to create.`, 'empty-wave');
  return { ...plan, waves };
}

export function createService(deps) {
  const now = deps.now || (() => new Date());
  const { storage } = deps;

  return {
    async getContextInfo(_payload, context) {
      await readSavedCredential(storage);
      const settings = await storage.getSettings();
      const index = await storage.getIndex();
      const ext = (context && context.extension) || {};
      const demo = deps.env && deps.env.PQ_DEMO_REPO ? safeRepoId(deps.env.PQ_DEMO_REPO) : null;
      return {
        projectKey: ext.project ? ext.project.key : null,
        moduleKey: (context && context.moduleKey) || null,
        isAdmin: await deps.isAdmin().catch(() => false),
        hasToken: !!settings.hasToken,
        demoRepo: demo ? display(demo) : null,
        demoTokenConfigured: !!(deps.env && deps.env.BB_DEMO_TOKEN),
        defaultRepo: settings.defaultRepo ? display(settings.defaultRepo) : demo ? display(demo) : null,
        lastRepo: index.length ? display(index[index.length - 1]) : null,
        scannedRepos: index.map(display),
        toolVersion: TOOL_VERSION,
      };
    },

    async listRepos() {
      const index = (await storage.getIndex()).slice(-MAX_PORTFOLIO).reverse();
      // Small summary records only, read in parallel: never reassemble whole scans for a table row.
      const repos = await mapLimit(index, 10, async (repoId) => {
        const [summary, job] = await Promise.all([storage.getScanSummary(repoId), storage.getJob(repoId)]);
        return portfolioRow(repoId, summary, job);
      });
      return { repos };
    },

    async startScan(payload = {}) {
      const { repoId } = parseRepo(payload.repo);
      const ref = payload.ref ? String(payload.ref).trim().slice(0, 200) : undefined;
      const job = await storage.getJob(repoId);
      if (job && (job.state === 'queued' || job.state === 'running') && now() - new Date(job.queuedAt || job.startedAt) < STALE_MS) {
        return { repoId, display: display(repoId), jobId: job.jobId, alreadyRunning: true };
      }
      // Cheap access check so a typo or a private repo fails here, not minutes later in the queue.
      const bb = await bitbucketFor(deps, repoId);
      const [ws, slug] = repoId.split(':');
      const info = await bb.getRepo(ws, slug);
      await storage.setJob(repoId, { state: 'queued', phase: 'Queued', ref: ref || info.mainBranch || null, queuedAt: now().toISOString(), error: null });
      const { jobId } = await deps.enqueue({ type: 'scan', repoId, ref: ref || null });
      await storage.patchJob(repoId, { jobId });
      return { repoId, display: display(repoId), jobId, isPrivate: info.isPrivate, branch: ref || info.mainBranch };
    },

    async getScanStatus(payload = {}) {
      const { repoId } = parseRepo(payload.repo || payload.repoId);
      let job = await storage.getJob(repoId);
      if (!job) return { repoId, state: 'none' };
      const since = job.startedAt || job.queuedAt;
      if ((job.state === 'queued' || job.state === 'running') && since && now() - new Date(since) > STALE_MS) {
        job = await storage.patchJob(repoId, { state: 'error', phase: 'Failed', error: 'The scan did not finish within the 15 minute limit. Try again; very large repositories may need a lower file limit in settings.' });
      }
      return { repoId, ...job };
    },

    async getScan(payload = {}) {
      const { repoId } = parseRepo(payload.repo || payload.repoId);
      const [scan, plan, job] = await Promise.all([storage.getScan(repoId), storage.getPlan(repoId), storage.getJob(repoId)]);
      if (!scan) return { found: false, repoId, display: display(repoId), job: job || null };
      return { found: true, job: job || null, ...buildDashboard(scan, plan, { repoId, filters: payload.filters, page: payload.page, pageSize: payload.pageSize }) };
    },

    async getPlan(payload = {}, context) {
      const { repoId } = parseRepo(payload.repo || payload.repoId);
      const plan = await storage.getPlan(repoId);
      if (!plan) return { found: false, repoId, display: display(repoId) };
      let jira = { epics: {}, items: {} };
      let projectKey = null;
      try { projectKey = projectKeyOf(payload, context); jira = await storage.getJiraMap(repoId, projectKey); } catch { /* global page: no project */ }
      return {
        found: true, repoId, display: display(repoId), projectKey, commit: plan.meta && plan.meta.commit,
        syncedAt: jira.syncedAt || null,
        waves: plan.waves.map((w) => ({
          wave: w.wave, title: w.title, rationale: w.rationale, epicKey: (jira.epics || {})[w.wave] || null,
          items: w.items.map((it) => ({
            key: it.key, title: it.title, priority: it.priority, effort: it.effort, labels: it.labels,
            findings: it.findingIds.length, description: it.description, issueKey: (jira.items || {})[it.key] || null,
          })),
        })),
      };
    },

    async previewJiraIssues(payload = {}, context) {
      const { repoId } = parseRepo(payload.repo || payload.repoId);
      const projectKey = projectKeyOf(payload, context);
      const plan = planForWave(await storage.getPlan(repoId), payload.wave);
      try {
        return { repoId, projectKey, ...(await previewSync({ jira: deps.jira, storage, repoId, projectKey, plan })) };
      } catch (e) {
        throw jiraUserError(e, projectKey);
      }
    },

    async createJiraIssues(payload = {}, context) {
      const { repoId } = parseRepo(payload.repo || payload.repoId);
      const projectKey = projectKeyOf(payload, context);
      const plan = planForWave(await storage.getPlan(repoId), payload.wave);
      try {
        const r = await syncPlanToJira({ jira: deps.jira, storage, repoId, projectKey, plan, commit: plan.meta && plan.meta.commit, now });
        const { issueTypes, ...rest } = r;
        return { repoId, projectKey, ...rest, epicType: issueTypes.epicType, childType: issueTypes.childType };
      } catch (e) {
        throw jiraUserError(e, projectKey);
      }
    },

    async getCbom(payload = {}) {
      const { repoId } = parseRepo(payload.repo || payload.repoId);
      const scan = await requireScan(deps, repoId);
      const meta = scan.meta || {};
      const cbom = toCBOM(scan.findings, {
        repo: display(repoId), commit: meta.commit, pqSignals: scan.pqSignals,
        timestamp: meta.scannedAt, toolVersion: TOOL_VERSION,
      });
      const json = JSON.stringify(cbom, null, 2);
      return {
        repoId, display: display(repoId), commit: meta.commit, fileName: `cbom-${repoId.replace(':', '-')}-${String(meta.commit || 'latest').slice(0, 12)}.cdx.json`,
        components: (cbom.components || []).length, bytes: Buffer.byteLength(json), json,
      };
    },

    async checkSnippet(payload = {}) {
      const r = await TOOLS.checkSnippet({ code: payload.code, language: payload.language || undefined, filename: payload.filename || undefined });
      return { text: r.text, findings: (r.data.findings || []).map((f) => ({ ...f })), pqSignals: r.data.pqSignals || [] };
    },

    async checkPullRequest(payload = {}) {
      const { repoId, workspace, slug } = parseRepo(payload.repo || payload.repoId);
      const prId = Number(String(payload.prId || '').replace(/^#/, '').replace(/.*\/pull-requests\//, ''));
      if (!Number.isInteger(prId) || prId < 1) throw new UserError('Enter a pull request number, for example 1.', 'bad-pr');
      const bb = await bitbucketFor(deps, repoId);
      const r = await evaluatePullRequest({ bitbucket: bb, ws: workspace, slug, prId });
      const brief = (f) => ({ id: f.id, path: f.path, line: f.line, algorithm: f.algorithm, severity: f.severity, context: f.context, threat: f.threat, hndl: f.hndl, snippet: f.snippet, replaceWith: f.recommendation && f.recommendation.replaceWith });
      return {
        repoId, display: display(repoId), pr: r.pr, verdict: r.verdict, result: r.result,
        blocking: r.blocking.map(brief), warnings: r.warnings.map(brief), removed: r.removed.map(brief), pqAdded: r.pqAdded,
        baseScore: r.baseScore, headScore: r.headScore, changedFiles: r.changedFiles, filesScanned: r.filesScanned, notChecked: r.notChecked,
      };
    },

    async getSettings() {
      await requireAdmin(deps);
      await readSavedCredential(storage);
      const s = await storage.getSettings();
      return { defaultRepo: s.defaultRepo ? display(s.defaultRepo) : '', maxFiles: s.maxFiles || 1200, hasToken: !!s.hasToken, legacyTokenRemoved: !!s.legacyTokenRemoved, tokenSavedAt: s.tokenSavedAt || null, demoTokenConfigured: !!(deps.env && deps.env.BB_DEMO_TOKEN) };
    },

    async saveSettings(payload = {}) {
      await requireAdmin(deps);
      const s = await storage.getSettings();
      if (payload.defaultRepo !== undefined) s.defaultRepo = payload.defaultRepo ? parseRepo(payload.defaultRepo).repoId : '';
      if (payload.maxFiles !== undefined) {
        const n = Number(payload.maxFiles);
        if (!Number.isInteger(n) || n < 50 || n > 1200) throw new UserError('File limit must be a whole number from 50 to 1200.', 'bad-input');
        s.maxFiles = n;
      }
      await storage.setSettings(s);
      return { ok: true };
    },

    async saveBitbucketCredential(payload = {}) {
      await requireAdmin(deps);
      const { token, warning } = checkAccessToken(payload);
      let testedRepo = null;
      if (payload.testRepo) {
        const { repoId, workspace, slug } = parseRepo(payload.testRepo);
        const bb = createBitbucketClient({ fetch: deps.fetch, credential: { kind: 'access-token', token }, credentialSource: 'new token' });
        await bb.getRepo(workspace, slug); // throws a readable UserError if the token cannot read it
        testedRepo = display(repoId);
      }
      await storage.setSecret({ kind: 'access-token', token });
      const s = await storage.getSettings();
      delete s.legacyTokenRemoved;
      await storage.setSettings({ ...s, hasToken: true, tokenKind: 'access-token', tokenSavedAt: now().toISOString() });
      return { ok: true, testedRepo, ...(warning ? { warning } : {}) }; // never echo the token
    },

    async deleteStoredResults() {
      await requireAdmin(deps);
      const deleted = await storage.deleteAllResults();
      return { ok: true, deleted };
    },

    async deleteBitbucketCredential() {
      await requireAdmin(deps);
      await storage.deleteSecret();
      const s = await storage.getSettings();
      delete s.legacyTokenRemoved;
      await storage.setSettings({ ...s, hasToken: false, tokenKind: null, tokenSavedAt: null });
      return { ok: true };
    },
  };
}

const ACCESS_TOKEN_PREFIX = 'ATCTT'; // Bitbucket repository, project and workspace access tokens
const ATLASSIAN_API_TOKEN_PREFIX = 'ATATT'; // personal Atlassian account API tokens (not accepted)

/**
 * Validate an admin-supplied Bitbucket access token. Only repository, project or workspace access
 * tokens are accepted. Personal Atlassian credentials (API tokens, emails, passwords, app passwords
 * in user:secret form) are refused. Unknown prefixes are accepted with a warning, not refused.
 * The error messages never include the token.
 */
export function checkAccessToken(payload = {}) {
  if (payload.kind !== undefined && payload.kind !== 'access-token') throw new UserError('PQ Ready only accepts a Bitbucket repository, project or workspace access token. Personal Atlassian API tokens and passwords are not supported.', 'bad-input');
  if (payload.email !== undefined || payload.password !== undefined || payload.username !== undefined) throw new UserError('PQ Ready does not take an email, username or password. Paste only a Bitbucket repository, project or workspace access token.', 'bad-input');
  const token = typeof payload.token === 'string' ? payload.token.trim() : '';
  if (token.length < 16 || token.length > 4000 || /\s/.test(token)) throw new UserError('That does not look like a Bitbucket access token. Paste the whole token without spaces.', 'bad-input');
  if (token.startsWith(ATLASSIAN_API_TOKEN_PREFIX)) throw new UserError('This is a personal Atlassian API token. PQ Ready does not accept personal account credentials. Create a repository, project or workspace access token in Bitbucket (Repository settings > Access tokens, scope Repositories: Read) and paste that instead.', 'bad-input');
  if (token.includes('@') || token.includes(':')) throw new UserError('That looks like an email or password, not an access token. Paste only a Bitbucket repository, project or workspace access token.', 'bad-input');
  const warning = token.startsWith(ACCESS_TOKEN_PREFIX) ? null : 'This token does not start with ATCTT, the usual prefix of Bitbucket access tokens. It was saved, but check that it is a repository, project or workspace access token and not a personal credential.';
  return { token, warning };
}

function jiraUserError(e, projectKey) {
  if (e instanceof UserError) return e;
  if (e.user) return new UserError(e.message, 'jira');
  if (e.status === 401 || e.status === 403) return new UserError(`You do not have permission to create issues in ${projectKey}.`, 'jira-permission');
  if (e.status === 404) return new UserError(`Project ${projectKey} was not found or you cannot see it.`, 'jira-not-found');
  return new UserError(`Jira rejected the request${e.jiraMessages && e.jiraMessages.length ? `: ${e.jiraMessages.slice(0, 2).join('; ')}` : ''}.`, 'jira');
}

/** Queue consumer body -> scan job. Shared by consumer.js and the smoke script. */
export async function handleQueueEvent(body, deps, jobId) {
  if (!body || body.type !== 'scan' || !body.repoId) return { ignored: true };
  const { repoId } = parseRepo(body.repoId);
  const bitbucket = await bitbucketFor(deps, repoId);
  return runScanJob({ repoId, ref: body.ref || undefined, jobId }, { storage: deps.storage, bitbucket, now: deps.now, log: deps.log });
}

/**
 * Wraps a service so every resolver returns `{ ok: true, data }` or `{ ok: false, error }`.
 * UserError messages are shown as is; anything else becomes a generic message (details stay in logs).
 */
export function safeHandlers(service, log = console) {
  const out = {};
  for (const [name, fn] of Object.entries(service)) {
    out[name] = async (payload, context) => {
      try {
        return { ok: true, data: await fn(payload || {}, context) };
      } catch (e) {
        if (e instanceof UserError) return { ok: false, error: e.message, code: e.code || null };
        log.error(`[pq-ready] ${name} failed: ${e && e.name}: ${e && e.message}`);
        return { ok: false, error: 'Something went wrong on our side. Try again; if it keeps happening, check the app logs.', code: 'internal' };
      }
    };
  }
  return out;
}

export { KEYS };
