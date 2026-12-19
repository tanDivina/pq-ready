// Rovo write action: `pq-create-plan-issues` (actionVerb CREATE). The PQ Ready agent turns the stored
// migration plan into Jira work: one epic per wave, one issue per plan item, created as the person
// chatting (api.asUser()), so Jira attributes the issues to them and enforces their permissions.
//
// It reuses the project page's resolver functions (service.previewJiraIssues / createJiraIssues), so
// the behaviour is identical to the "Create Jira issues" button: idempotent, labels plus a KVS mapping,
// a re-run updates changed issues and leaves unchanged ones alone, partial runs continue on the next call.
//
// Two steps, because Rovo does not document a built-in confirmation for CREATE actions:
//   1. confirm missing or false: a dry run (previewSync, no writes) that reports what would be created
//      or updated, and tells the agent to ask the user before calling again;
//   2. confirm=true: the real sync.
// Agents run by automation rules never invoke CREATE actions (Forge docs), so this only runs from chat.
//
// Not exposed through rovo:mcp on purpose: external MCP clients have no PQ Ready prompt that asks for
// confirmation first. Handlers never throw; failures come back as text the agent can relay.

import { normalizeRepoId, resolveRepo, display } from './forge.js';

const PROJECT_KEY_RE = /^[A-Z][A-Z0-9_]{0,49}$/i;

function str(v) {
  if (v === undefined || v === null) return undefined;
  const s = String(v).trim();
  return s ? s : undefined;
}

function truthy(v) {
  if (v === true) return true;
  return typeof v === 'string' && ['true', 'yes', 'y', '1'].includes(v.trim().toLowerCase());
}

/** Inputs of the Rovo action, with the Jira project from the chat context as a fallback. */
export function adaptCreateInput(payload = {}) {
  const p = payload && typeof payload === 'object' ? payload : {};
  const ctxProject = p.context && typeof p.context === 'object' && p.context.jira ? p.context.jira.projectKey : undefined;
  const projectKey = str(p.projectKey ?? p.project ?? ctxProject);
  const errors = [];
  if (!projectKey) errors.push('projectKey is required: ask the user which Jira project the issues go into (for example PAY)');
  else if (!PROJECT_KEY_RE.test(projectKey)) errors.push(`"${projectKey}" is not a Jira project key (letters, digits and _, starting with a letter)`);
  let wave;
  const rawWave = str(p.wave);
  if (rawWave !== undefined) {
    wave = Number.parseInt(rawWave, 10);
    if (wave === 0) wave = undefined;
    else if (![1, 2, 3].includes(wave)) errors.push('wave must be 1, 2 or 3 (omit it for all waves)');
  }
  if (errors.length) return { error: `Cannot create plan issues: ${errors.join('; ')}.` };
  return { input: { projectKey: projectKey.toUpperCase(), repo: str(p.repo ?? p.repository), wave, confirm: truthy(p.confirm) } };
}

function itemLine(r) {
  return `- ${r.key}${r.title ? `: ${r.title}` : ''}${r.kind === 'epic' ? ` (wave ${r.wave} epic)` : ''}`;
}

/** Plain-language summary of a sync result for the agent to quote. */
export function describeSync(r) {
  const scope = r.wave ? `wave ${r.wave} of the migration plan` : 'the migration plan';
  const lines = [
    `Synced ${scope} for **${display(r.repoId)}** into Jira project **${r.projectKey}**: ${r.created.length} created, ${r.updated.length} updated, ${r.unchanged.length} unchanged${r.errors.length ? `, ${r.errors.length} failed` : ''}.`,
  ];
  if (r.created.length) lines.push('', 'Created:', ...r.created.slice(0, 25).map(itemLine));
  if (r.created.length > 25) lines.push(`- and ${r.created.length - 25} more`);
  if (r.updated.length) lines.push('', `Updated: ${r.updated.slice(0, 25).map((u) => u.key).join(', ')}${r.updated.length > 25 ? ', ...' : ''}`);
  if (r.errors.length) lines.push('', 'Failed:', ...r.errors.slice(0, 5).map((e) => `- ${e.planKey || `wave ${e.wave} epic`}: ${e.message}`));
  if (r.partial) lines.push('', `Stopped early to stay within the time limit; ${r.remaining} issue(s) are left. Run the action again with the same inputs to continue. Nothing will be duplicated.`);
  if (!r.parentLinked) lines.push('', 'This project does not accept parent links, so issues are grouped by the labels pq-ready and pq-wave-N instead.');
  lines.push('', 'Running it again later updates these issues instead of creating new ones.');
  return lines.join('\n');
}

function describePreview(p, wave) {
  const scope = wave ? `wave ${wave} of the migration plan` : 'the migration plan';
  if (!p.canCreate) return `Project **${p.projectKey}** has no standard issue type PQ Ready can create. Nothing was created.`;
  const items = p.rows.filter((r) => r.planKey);
  return [
    `Not created yet. Syncing ${scope} for **${display(p.repoId)}** into **${p.projectKey}** would create ${p.toCreate} and update or keep ${p.toUpdate} issue(s) (${items.length} plan items plus one ${p.epicType ? p.epicType.name : (p.childType && p.childType.name) || 'epic'} per wave), as you.`,
    '',
    ...items.slice(0, 10).map((r) => `- wave ${r.wave}, ${r.priority || 'no priority'}: ${r.title}${r.issueKey ? ` (exists as ${r.issueKey})` : ''}`),
    ...(items.length > 10 ? [`- and ${items.length - 10} more`] : []),
    '',
    'Ask the user to confirm. Only after they say yes, call Create plan issues again with the same inputs and confirm=true.',
  ].join('\n');
}

/**
 * Builds the write handler around a service factory. Production uses createService(forgeDeps());
 * tests inject a service over fakes.
 * @param {{ getService?: () => Promise<{ service: object, storage: object }>, log?: Pick<Console,'error'> }} [opts]
 */
export function createWriteHandlers(opts = {}) {
  const getService = opts.getService || defaultService;
  const log = opts.log || console;

  async function createPlanIssues(payload = {}) {
    const adapted = adaptCreateInput(payload);
    if (adapted.error) return { text: adapted.error, data: { ok: false, error: adapted.error } };
    const { projectKey, repo: rawRepo, wave, confirm } = adapted.input;
    try {
      const { service, storage } = await getService();
      const index = (await storage.getIndex()).map(String);
      let repoId;
      if (rawRepo) {
        const r = await resolveRepo({ get: async () => index }, rawRepo, { index: 'index' });
        if (r.error) return { text: r.error, data: { ok: false, error: r.error } };
        repoId = r.repo;
      } else repoId = index[index.length - 1];
      if (!repoId || !index.some((x) => normalizeRepoId(x).toLowerCase() === normalizeRepoId(repoId).toLowerCase())) {
        const msg = `No scan is stored for ${repoId ? display(repoId) : 'any repo'} yet. Open the PQ Ready tab in a Jira project and click Scan first.`;
        return { text: msg, data: { ok: false, error: msg } };
      }
      const args = { repo: repoId, projectKey, ...(wave ? { wave } : {}) };
      if (!confirm) {
        const p = await service.previewJiraIssues(args);
        return { text: describePreview(p, wave), data: { ok: true, dryRun: true, repo: repoId, projectKey, wave: wave || null, toCreate: p.toCreate, toUpdate: p.toUpdate, canCreate: p.canCreate } };
      }
      const r = await service.createJiraIssues(args);
      const out = { ...r, wave };
      return {
        text: describeSync(out),
        data: {
          ok: r.errors.length === 0, dryRun: false, repo: repoId, projectKey, wave: wave || null,
          created: r.created.length, updated: r.updated.length, unchanged: r.unchanged.length, failed: r.errors.length,
          partial: r.partial, remaining: r.remaining,
          createdKeys: r.created.map((c) => c.key), updatedKeys: r.updated.map((c) => c.key),
          epics: r.map ? r.map.epics : {},
        },
      };
    } catch (e) {
      // UserError messages (permission, missing project, lock, empty wave) are safe to show as is.
      const user = !!(e && (e.name === 'UserError' || e.user === true));
      if (!user) log.error(`[pq-ready] createPlanIssues failed: ${e && e.name}: ${e && e.message}`);
      const msg = user ? e.message : 'PQ Ready could not reach Jira right now. Try again in a minute, or use Create Jira issues on the PQ Ready project page.';
      return { text: msg, data: { ok: false, error: msg } };
    }
  }

  return { createPlanIssues };
}

async function defaultService() {
  const [{ createService }, { forgeDeps }] = await Promise.all([import('../forge/service.js'), import('../forge/deps.js')]);
  const deps = forgeDeps();
  return { service: createService(deps), storage: deps.storage };
}

/** Forge function handler: manifest `handler: rovo/actions.createPlanIssues`. */
export const createPlanIssues = createWriteHandlers().createPlanIssues;
