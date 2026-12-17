// The scan job: Bitbucket repo at one commit -> scanFiles -> buildMigrationPlan -> KVS.
// Pure orchestration; storage and the Bitbucket client are injected so the smoke script and tests
// run it against local files.

import { scanFiles, buildMigrationPlan } from '../scanner/index.js';
import { UserError, display } from './keys.js';

export const TOOL_VERSION = 'pq-ready 0.1.0';

/**
 * @param {{ repoId: string, ref?: string, jobId?: string }} job
 * @param {{ storage: ReturnType<import('./storage.js').createStorage>, bitbucket: ReturnType<import('./bitbucket.js').createBitbucketClient>,
 *           now?: () => Date, log?: Pick<Console, 'error'|'log'> }} deps
 */
export async function runScanJob(job, deps) {
  const { storage, bitbucket } = deps;
  const now = deps.now || (() => new Date());
  const log = deps.log || console;
  const { repoId } = job;
  const [ws, slug] = repoId.split(':');
  const started = now();
  await storage.patchJob(repoId, { state: 'running', jobId: job.jobId || null, ref: job.ref || null, phase: 'Resolving repository', startedAt: started.toISOString(), error: null });
  try {
    const repo = await bitbucket.getRepo(ws, slug);
    const ref = job.ref || repo.mainBranch || 'HEAD';
    const commit = await bitbucket.resolveCommit(ws, slug, ref);
    await storage.patchJob(repoId, { phase: 'Downloading files', commit: commit.hash });

    const fetched = await bitbucket.fetchFiles(ws, slug, commit.hash, { onPhase: (phase) => storage.patchJob(repoId, { phase }) });
    await storage.patchJob(repoId, { phase: 'Scanning', files: fetched.files.length });

    const scan = scanFiles(fetched.files, { repo: display(repoId), commit: commit.hash });
    // Files the fetcher left out are reported, never silently dropped.
    scan.skipped = [...fetched.skipped, ...(scan.skipped || [])];
    scan.skippedFiles = (scan.skippedFiles || 0) + fetched.skipped.length;
    scan.meta = {
      ...scan.meta,
      repoId,
      branch: ref,
      commitDate: commit.date || null,
      commitMessage: commit.message || null,
      htmlUrl: repo.htmlUrl,
      isPrivate: repo.isPrivate,
      fetchMethod: fetched.method,
      bitbucketRequests: fetched.requests,
      credential: bitbucket.credentialSource,
      scannedAt: now().toISOString(),
      toolVersion: TOOL_VERSION,
    };
    const plan = buildMigrationPlan(scan.findings);
    plan.meta = { repoId, commit: commit.hash, builtAt: scan.meta.scannedAt };

    await storage.patchJob(repoId, { phase: 'Saving results' });
    await storage.writeScan(repoId, scan);
    await storage.writePlan(repoId, plan);
    await storage.appendToIndex(repoId);
    const done = await storage.patchJob(repoId, {
      state: 'done', phase: 'Done', finishedAt: now().toISOString(), files: scan.scannedFiles, skipped: scan.skippedFiles,
      findings: scan.summary.total, score: scan.summary.readinessScore, method: fetched.method,
    });
    return { scan, plan, job: done };
  } catch (err) {
    const message = err instanceof UserError ? err.message : 'The scan failed unexpectedly. Try again; if it keeps failing, check the app logs.';
    // Log the class of error only. Never log file contents, URLs with tokens or the token itself.
    log.error(`[pq-ready] scan of ${repoId} failed: ${err && err.name}: ${err instanceof UserError ? err.message : err && err.message}`);
    await storage.patchJob(repoId, { state: 'error', phase: 'Failed', error: message, code: err && err.code ? err.code : null, finishedAt: now().toISOString() });
    return { error: message };
  }
}
