// Writes a migration plan into Jira: one epic per wave, one issue per PlanItem.
// Idempotent: PlanItem.key -> issue key is stored in KVS (pq:jira:{repoId}:{projectKey}) after every
// bulk create, and every issue also carries labels (repo + plan item key), so a lost mapping is
// recovered by a JQL search instead of creating duplicates. A re-run updates changed issues and
// leaves unchanged ones alone.
//
// JQL search is eventually consistent, so the search only ever ADDS mappings. A stored mapping the
// search does not return is checked with GET /rest/api/3/issue/{key}; only a 404 drops it.
// A short KVS lock stops two people syncing the same plan into the same project at once, and the
// run stops before the 25 s resolver limit and reports `partial` so a second click continues it.
//
// Pure: `jira(method, path, body)` is injected (api.asUser().requestJira in production).

import { createHash } from 'node:crypto';
import { markdownToAdf } from './adf.js';
import { display } from './keys.js';
import { mapLimit } from './bitbucket.js';

const BULK_MAX = 50;
/** Stop starting new Jira writes after this long; a UI resolver has 25 s in total. */
export const SYNC_BUDGET_MS = 18_000;
const LOCK_MS = 60_000;

const WAVE_PRIORITY = { 1: 'Highest', 2: 'High', 3: 'Medium' };

/** Label safe form of a repo id (Jira labels cannot contain spaces). */
export function repoLabel(repoId) {
  return `pq-repo-${repoId.replace(/[^A-Za-z0-9_.-]+/g, '-')}`.slice(0, 255).toLowerCase();
}

const hash = (v) => createHash('sha256').update(JSON.stringify(v)).digest('hex').slice(0, 16);

async function call(jira, method, path, body) {
  const res = await jira(method, path, body);
  if (!res.ok) {
    const msgs = res.data && (res.data.errorMessages || []).concat(Object.values(res.data.errors || {}));
    const err = new Error(`Jira ${method} ${path.split('?')[0]} returned ${res.status}${msgs && msgs.length ? `: ${msgs.join('; ')}` : ''}`);
    err.status = res.status;
    err.jiraMessages = msgs || [];
    throw err;
  }
  return res.data;
}

/** Issue types and the fields of the chosen child type. */
export async function discoverProject(jira, projectKey) {
  const data = await call(jira, 'GET', `/rest/api/3/issue/createmeta/${encodeURIComponent(projectKey)}/issuetypes?maxResults=100`);
  const types = (data.issueTypes || data.values || []).filter((t) => !t.subtask);
  const epic = types.find((t) => t.hierarchyLevel === 1) || types.find((t) => /^epic$/i.test(t.name)) || null;
  const level0 = types.filter((t) => (t.hierarchyLevel ?? 0) === 0);
  const child = level0.find((t) => /^task$/i.test(t.name)) || level0.find((t) => /^story$/i.test(t.name)) || level0[0] || null;
  let childFields = [];
  if (child) {
    const f = await call(jira, 'GET', `/rest/api/3/issue/createmeta/${encodeURIComponent(projectKey)}/issuetypes/${child.id}?maxResults=200`);
    childFields = f.fields || f.values || [];
  }
  const fieldIds = new Set(childFields.map((x) => x.fieldId || x.key));
  const priorityField = childFields.find((x) => (x.fieldId || x.key) === 'priority');
  const priorities = priorityField && priorityField.allowedValues ? priorityField.allowedValues.map((p) => p.name) : [];
  return {
    epicType: epic ? { id: epic.id, name: epic.name } : null,
    childType: child ? { id: child.id, name: child.name } : null,
    supportsParent: !!epic && fieldIds.has('parent'),
    priorities,
    issueTypes: types.map((t) => t.name),
  };
}

/** Existing PQ Ready issues for this repo in this project, by label. */
export async function findExisting(jira, projectKey, repoId) {
  const found = {};
  let nextPageToken;
  for (let guard = 0; guard < 20; guard++) {
    const body = {
      jql: `project = "${projectKey}" AND labels = "${repoLabel(repoId)}"`,
      fields: ['labels', 'summary', 'status', 'issuetype'],
      maxResults: 100,
      ...(nextPageToken ? { nextPageToken } : {}),
    };
    const data = await call(jira, 'POST', '/rest/api/3/search/jql', body);
    for (const i of data.issues || []) {
      for (const l of i.fields.labels || []) {
        if (/^pq-w\d-/.test(l) || /^pq-epic-wave-\d$/.test(l)) found[l] = { key: i.key, status: i.fields.status && i.fields.status.name };
      }
    }
    if (!data.nextPageToken || data.isLast) break;
    nextPageToken = data.nextPageToken;
  }
  return found;
}

function footer(repoId, commit, item) {
  return `\n\n**Source:** PQ Ready scan of ${display(repoId)}${commit ? ` at commit \`${String(commit).slice(0, 12)}\`` : ''}. Plan item key \`${item.key}\`, effort ${item.effort}, ${item.findingIds.length} finding${item.findingIds.length === 1 ? '' : 's'}. Re-running "Create in Jira" updates this issue.`;
}

function epicDescription(repoId, wave) {
  return `${wave.rationale}\n\n**Items in this wave:** ${wave.items.length}\n\n**Source:** PQ Ready migration plan for ${display(repoId)}.`;
}

/** What would happen, without writing anything. */
export async function previewSync({ jira, storage, repoId, projectKey, plan }) {
  const meta = await discoverProject(jira, projectKey);
  const map = await storage.getJiraMap(repoId, projectKey);
  const existing = await findExisting(jira, projectKey, repoId);
  const rows = [];
  for (const w of plan.waves) {
    if (!w.items.length) continue;
    const ek = (map.epics || {})[w.wave] || (existing[`pq-epic-wave-${w.wave}`] || {}).key;
    rows.push({ kind: meta.epicType ? meta.epicType.name : (meta.childType && meta.childType.name), wave: w.wave, title: w.title, action: ek ? 'update' : 'create', issueKey: ek || null });
    for (const it of w.items) {
      const k = (map.items || {})[it.key] || (existing[it.key] || {}).key;
      rows.push({ kind: meta.childType && meta.childType.name, wave: w.wave, planKey: it.key, title: it.title, priority: it.priority, action: k ? 'update' : 'create', issueKey: k || null });
    }
  }
  return {
    ...meta,
    canCreate: !!meta.childType,
    rows,
    toCreate: rows.filter((r) => r.action === 'create').length,
    toUpdate: rows.filter((r) => r.action === 'update').length,
  };
}

/**
 * Creates or updates epics and issues. Returns `{ created, updated, unchanged, errors, map }`.
 * @param {{ jira: Function, storage: object, repoId: string, projectKey: string, plan: object, commit?: string, now?: () => Date }} args
 */
export async function syncPlanToJira(args) {
  const { storage, repoId, projectKey } = args;
  const lockName = `jira:${repoId}:${projectKey}`;
  if (storage.acquireLock && !(await storage.acquireLock(lockName, LOCK_MS))) {
    throw Object.assign(new Error(`Someone is already creating these issues in ${projectKey}. Wait a minute, then reload the plan.`), { user: true });
  }
  try {
    return await syncLocked(args);
  } finally {
    if (storage.releaseLock) await storage.releaseLock(lockName);
  }
}

/** Keeps a stored mapping unless Jira says the issue is gone (404). Returns the key to use, or null. */
async function verifyIssue(jira, key) {
  const res = await jira('GET', `/rest/api/3/issue/${encodeURIComponent(key)}?fields=labels`);
  if (res.status === 404) return null;
  if (res.ok && res.data && res.data.key) return res.data.key; // moved issues answer with their new key
  return key; // permission or transient errors: keep the mapping rather than risk a duplicate
}

async function syncLocked(args) {
  const { jira, storage, repoId, projectKey, plan, commit } = args;
  const now = args.now || (() => new Date());
  const clock = args.clock || (() => Date.now());
  const budgetMs = args.budgetMs ?? SYNC_BUDGET_MS;
  const t0 = clock();
  const overBudget = () => clock() - t0 > budgetMs;
  const meta = await discoverProject(jira, projectKey);
  if (!meta.childType) throw Object.assign(new Error(`Project ${projectKey} has no standard issue type PQ Ready can create.`), { user: true });
  const map = await storage.getJiraMap(repoId, projectKey);
  map.epics = map.epics || {};
  map.items = map.items || {};
  map.hashes = map.hashes || {};
  const existing = await findExisting(jira, projectKey, repoId);
  const rl = repoLabel(repoId);
  const result = { created: [], updated: [], unchanged: [], errors: [], parentLinked: meta.supportsParent, issueTypes: meta, partial: false, remaining: 0 };
  const save = async () => {
    map.syncedAt = now().toISOString();
    map.commit = commit || null;
    await storage.setJiraMap(repoId, projectKey, map);
  };
  const prio = (p) => (meta.priorities.includes(p) ? { name: p } : undefined);

  // Recover mappings from labels if KVS lost them (or issues were made by an earlier run).
  for (const w of plan.waves) {
    if (!map.epics[w.wave] && existing[`pq-epic-wave-${w.wave}`]) map.epics[w.wave] = existing[`pq-epic-wave-${w.wave}`].key;
    for (const it of w.items) if (!map.items[it.key] && existing[it.key]) map.items[it.key] = existing[it.key].key;
  }
  // A mapping the (eventually consistent) search did not return is checked one by one; only an
  // issue Jira reports as gone (404) is dropped and created again.
  const live = new Set(Object.values(existing).map((e) => e.key));
  const unconfirmed = [
    ...Object.entries(map.epics).filter(([, k]) => !live.has(k)).map(([w, k]) => ({ bucket: map.epics, id: w, k })),
    ...Object.entries(map.items).filter(([, k]) => !live.has(k)).map(([pk, k]) => ({ bucket: map.items, id: pk, k })),
  ];
  await mapLimit(unconfirmed, 5, async ({ bucket, id, k }) => {
    const key = await verifyIssue(jira, k);
    if (key) bucket[id] = key;
    else { delete bucket[id]; delete map.hashes[id]; delete map.hashes[`epic-${id}`]; }
  });

  const waves = plan.waves.filter((w) => w.items.length);

  // 1. Epics (or a Task per wave when the project has no epic type).
  const epicType = meta.epicType || meta.childType;
  const epicFields = (w) => ({
    summary: `PQ Ready ${w.title} (${display(repoId)})`.slice(0, 254),
    description: markdownToAdf(epicDescription(repoId, w)),
  });
  const epicLabels = (w) => ['pq-ready', rl, `pq-wave-${w.wave}`, `pq-epic-wave-${w.wave}`];
  const newEpics = waves.filter((w) => !map.epics[w.wave]);
  if (newEpics.length) {
    const created = await bulkCreate(jira, newEpics.map((w) => ({
      fields: { project: { key: projectKey }, issuetype: { id: epicType.id }, ...epicFields(w), labels: epicLabels(w), ...(prio(WAVE_PRIORITY[w.wave]) ? { priority: prio(WAVE_PRIORITY[w.wave]) } : {}) },
    })));
    created.forEach((r, i) => {
      const w = newEpics[i];
      if (r.key) { map.epics[w.wave] = r.key; map.hashes[`epic-${w.wave}`] = hash(epicFields(w)); result.created.push({ kind: 'epic', wave: w.wave, key: r.key, title: epicFields(w).summary }); }
      else result.errors.push({ kind: 'epic', wave: w.wave, message: r.error });
    });
    await save(); // never lose created keys, even if a later step times out
  }
  const epicUpdates = waves.filter((w) => map.epics[w.wave] && !newEpics.includes(w));
  await mapLimit(epicUpdates, 4, async (w) => {
    const f = epicFields(w);
    const h = hash(f);
    const key = map.epics[w.wave];
    if (map.hashes[`epic-${w.wave}`] === h) { result.unchanged.push({ kind: 'epic', wave: w.wave, key }); return; }
    if (overBudget()) { result.partial = true; result.remaining++; return; }
    try {
      await call(jira, 'PUT', `/rest/api/3/issue/${key}?notifyUsers=false`, { fields: f, update: { labels: epicLabels(w).map((l) => ({ add: l })) } });
      map.hashes[`epic-${w.wave}`] = h;
      result.updated.push({ kind: 'epic', wave: w.wave, key });
    } catch (e) { result.errors.push({ kind: 'epic', wave: w.wave, key, message: e.message }); }
  });

  // 2. One issue per PlanItem, child of its wave epic when the project supports `parent`.
  const itemFields = (w, it) => ({
    summary: it.title.slice(0, 254),
    description: markdownToAdf(it.description + footer(repoId, commit, it)),
  });
  const itemLabels = (w, it) => [...new Set([...(it.labels || []), 'pq-ready', rl, it.key, `pq-wave-${w.wave}`])].map((l) => l.replace(/\s+/g, '-'));
  const newItems = [];
  const updItems = [];
  for (const w of waves) for (const it of w.items) (map.items[it.key] ? updItems : newItems).push({ w, it });

  let useParent = meta.supportsParent;
  for (let i = 0; i < newItems.length; i += BULK_MAX) {
    if (overBudget()) { result.partial = true; result.remaining += newItems.length - i; break; }
    const chunk = newItems.slice(i, i + BULK_MAX);
    const build = (withParent) => chunk.map(({ w, it }) => ({
      fields: {
        project: { key: projectKey }, issuetype: { id: meta.childType.id }, ...itemFields(w, it), labels: itemLabels(w, it),
        ...(prio(it.priority) ? { priority: prio(it.priority) } : {}),
        ...(withParent && map.epics[w.wave] ? { parent: { key: map.epics[w.wave] } } : {}),
      },
    }));
    let created = await bulkCreate(jira, build(useParent));
    if (useParent && created.every((r) => !r.key) && created.some((r) => /parent/i.test(r.error || ''))) {
      useParent = false; // the project rejects `parent` (template differences); fall back to labels only
      result.parentLinked = false;
      created = await bulkCreate(jira, build(false));
    }
    created.forEach((r, j) => {
      const { w, it } = chunk[j];
      if (r.key) { map.items[it.key] = r.key; map.hashes[it.key] = hash(itemFields(w, it)); result.created.push({ kind: 'item', wave: w.wave, planKey: it.key, key: r.key, title: it.title }); }
      else result.errors.push({ kind: 'item', wave: w.wave, planKey: it.key, message: r.error });
    });
    await save();
  }
  await mapLimit(updItems, 5, async ({ w, it }) => {
    const key = map.items[it.key];
    const f = itemFields(w, it);
    const h = hash(f);
    if (map.hashes[it.key] === h) { result.unchanged.push({ kind: 'item', wave: w.wave, planKey: it.key, key }); return; }
    if (overBudget()) { result.partial = true; result.remaining++; return; }
    try {
      await call(jira, 'PUT', `/rest/api/3/issue/${key}?notifyUsers=false`, { fields: f, update: { labels: itemLabels(w, it).map((l) => ({ add: l })) } });
      map.hashes[it.key] = h;
      result.updated.push({ kind: 'item', wave: w.wave, planKey: it.key, key, title: it.title });
    } catch (e) { result.errors.push({ kind: 'item', wave: w.wave, planKey: it.key, key, message: e.message }); }
  });

  await save();
  result.map = { epics: map.epics, items: map.items, syncedAt: map.syncedAt };
  return result;
}

/** POST /rest/api/3/issue/bulk; returns one `{key}` or `{error}` per input, in order. */
async function bulkCreate(jira, issueUpdates) {
  const res = await jira('POST', '/rest/api/3/issue/bulk', { issueUpdates });
  const data = res.data || {};
  const out = issueUpdates.map(() => ({ error: `Jira returned ${res.status}` }));
  const failed = new Map((data.errors || []).map((e) => [e.failedElementNumber, e]));
  let created = 0;
  for (let i = 0; i < issueUpdates.length; i++) {
    if (failed.has(i)) {
      const e = failed.get(i).elementErrors || {};
      out[i] = { error: [...(e.errorMessages || []), ...Object.entries(e.errors || {}).map(([k, v]) => `${k}: ${v}`)].join('; ') || 'rejected by Jira' };
    } else if (data.issues && data.issues[created]) {
      out[i] = { key: data.issues[created].key, id: data.issues[created].id };
      created++;
    }
  }
  return out;
}
