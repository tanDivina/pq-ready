// PR guard: did this pull request ADD quantum-vulnerable crypto?
// Scans only the files the PR changed, at the destination commit (base) and the source commit
// (head), and compares them with diffFindings (rename and line-move tolerant).
//
// Used by the Jira app ("Check a pull request" in the project page) and written so the optional
// Bitbucket companion app (bitbucket:mergeCheck, docs/ARCHITECTURE.md) can reuse it unchanged:
// `evaluateFiles` is pure and `mergeCheckResult` returns the merge check response shape.

import { scanFiles, diffFindings } from '../scanner/index.js';
import { wantPath, mapLimit } from './bitbucket.js';

export const DEFAULT_POLICY = {
  /** Added findings that block: Shor-broken crypto at these severities in production code. */
  blockSeverities: ['critical', 'high'],
  blockThreats: ['shor-broken'],
  blockContexts: ['production'],
  maxFiles: 40,
};

function sortAdded(a, b) {
  const r = { critical: 0, high: 1, medium: 2, low: 3 };
  return r[a.severity] - r[b.severity] || a.path.localeCompare(b.path) || a.line - b.line;
}

/**
 * @param {{path: string, content: string}[]} baseFiles  changed files at the base commit
 * @param {{path: string, content: string}[]} headFiles  changed files at the head commit
 */
export function evaluateFiles(baseFiles, headFiles, policy = DEFAULT_POLICY, meta = {}) {
  const p = { ...DEFAULT_POLICY, ...policy };
  const base = scanFiles(baseFiles, { repo: meta.repo, commit: meta.baseCommit });
  const head = scanFiles(headFiles, { repo: meta.repo, commit: meta.headCommit });
  const { added, removed } = diffFindings(base.findings, head.findings);
  const blocks = (f) => p.blockThreats.includes(f.threat) && p.blockSeverities.includes(f.severity) && p.blockContexts.includes(f.context);
  const blocking = added.filter(blocks).sort(sortAdded);
  const warnings = added.filter((f) => !blocks(f)).sort(sortAdded);
  const basePq = new Set(base.pqSignals.map((s) => `${s.path}|${s.algorithm}`));
  const pqAdded = head.pqSignals.filter((s) => !basePq.has(`${s.path}|${s.algorithm}`));
  return {
    verdict: blocking.length ? 'block' : warnings.length ? 'warn' : 'pass',
    added: added.sort(sortAdded),
    removed,
    blocking,
    warnings,
    pqAdded,
    baseScore: base.summary.readinessScore,
    headScore: head.summary.readinessScore,
    filesScanned: headFiles.length,
    policy: p,
  };
}

/** Merge check response: `{ success, message }`. Message kept under 1,000 characters. */
export function mergeCheckResult(ev) {
  const fmt = (f) => `${f.path}:${f.line} ${f.algorithm} (${f.severity}) -> ${f.recommendation ? f.recommendation.replaceWith : 'see PQ Ready'}`;
  if (ev.verdict === 'block') {
    const shown = ev.blocking.slice(0, 3).map(fmt);
    const more = ev.blocking.length - shown.length;
    const msg = `PQ Ready: this pull request adds ${ev.blocking.length} quantum-vulnerable crypto use${ev.blocking.length === 1 ? '' : 's'} in production code. ${shown.join('; ')}${more > 0 ? `; and ${more} more` : ''}.`;
    return { success: false, message: msg.slice(0, 1000) };
  }
  const unread = (ev.unreadable || []).length;
  if (ev.verdict === 'warn' && !ev.warnings.length && unread) {
    return { success: true, message: `PQ Ready: ${unread} changed file${unread === 1 ? '' : 's'} could not be read at the source commit and ${unread === 1 ? 'was' : 'were'} not checked; review ${unread === 1 ? 'it' : 'them'} by hand.` };
  }
  if (ev.verdict === 'warn') {
    return { success: true, message: `PQ Ready: no blocking findings. ${ev.warnings.length} lower-risk addition${ev.warnings.length === 1 ? '' : 's'} (test code, hashes or weaker severity) to review.`.slice(0, 1000) };
  }
  return { success: true, message: `PQ Ready: no new quantum-vulnerable crypto${ev.removed.length ? `; ${ev.removed.length} finding${ev.removed.length === 1 ? '' : 's'} removed` : ''}.` };
}

/**
 * Fetches the changed files of a Bitbucket pull request and evaluates it.
 * @param {{ bitbucket: ReturnType<import('./bitbucket.js').createBitbucketClient>, ws: string, slug: string, prId: number, policy?: object }} args
 */
export async function evaluatePullRequest({ bitbucket, ws, slug, prId, policy }) {
  const p = { ...DEFAULT_POLICY, ...(policy || {}) };
  const pr = await bitbucket.getPullRequest(ws, slug, prId);
  const stat = await bitbucket.getPullRequestDiffstat(ws, slug, prId);
  const changed = stat.filter((s) => (s.newPath && wantPath(s.newPath)) || (s.oldPath && wantPath(s.oldPath)));
  const capped = changed.slice(0, p.maxFiles);
  const notChecked = changed.slice(p.maxFiles).map((s) => s.newPath || s.oldPath);
  const unreadable = [];
  // Head files come from the source repository, which is a fork for fork pull requests.
  const [headWs, headSlug] = pr.sourceRepo && pr.sourceRepo.includes('/') ? pr.sourceRepo.split('/') : [ws, slug];
  // Fetch both sides concurrently: a resolver has 25 s.
  const fetched = await mapLimit(capped, 8, async (s) => {
    const wantHead = !!(s.newPath && s.status !== 'removed');
    const [b, h] = await Promise.all([
      s.oldPath && s.status !== 'added' ? bitbucket.getFile(ws, slug, pr.destinationCommit, s.oldPath) : null,
      wantHead ? bitbucket.getFile(headWs, headSlug, pr.sourceCommit, s.newPath) : null,
    ]);
    // A changed file missing on the head side was not checked. Never treat it as clean (fail closed).
    if (wantHead && h === null) unreadable.push(s.newPath);
    return { s, b, h };
  });
  const baseFiles = fetched.filter((x) => x.b !== null).map((x) => ({ path: x.s.oldPath, content: x.b }));
  const headFiles = fetched.filter((x) => x.h !== null).map((x) => ({ path: x.s.newPath, content: x.h }));
  const ev = evaluateFiles(baseFiles, headFiles, p, { repo: `${ws}/${slug}`, baseCommit: pr.destinationCommit, headCommit: pr.sourceCommit });
  if (unreadable.length && ev.verdict === 'pass') ev.verdict = 'warn';
  ev.unreadable = unreadable;
  return { pr, ...ev, changedFiles: changed.length, notChecked: [...notChecked, ...unreadable], unreadable, result: mergeCheckResult(ev) };
}
