// Turns a stored scan (and plan) into the data the UI renders. Pure, no Forge imports.
// Every number shown comes from the scan; the score formula is returned with its inputs so the UI
// can show exactly how the readiness score was produced.

import { WEIGHTS, HALF_POINT } from '../scanner/index.js';
import { PQ_BONUS_PER_ALG, PQ_BONUS_MAX } from '../scanner/score.js';
import { fileUrl } from './bitbucket.js';
import { display } from './keys.js';

export const SEVERITIES = ['critical', 'high', 'medium', 'low'];
export const PRIMITIVES = ['key-exchange', 'signature', 'encryption', 'hash', 'protocol', 'key-material', 'certificate'];
export const CONTEXTS = ['production', 'test', 'vendor', 'docs'];
const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3 };
const MAX_PAGE_SIZE = 100;

export const PRIMITIVE_LABEL = {
  'key-exchange': 'Key exchange', signature: 'Signature', encryption: 'Encryption', hash: 'Hash',
  protocol: 'Protocol', 'key-material': 'Key material', certificate: 'Certificate',
};

export function sortFindings(a, b) {
  return (SEV_RANK[a.severity] - SEV_RANK[b.severity]) || (Number(b.hndl) - Number(a.hndl)) || a.path.localeCompare(b.path) || a.line - b.line;
}

/** Normalizes UI filters. Unknown values are dropped, never trusted. */
export function normalizeFilters(f = {}) {
  const arr = (v, allowed) => [].concat(v || []).map(String).filter((x) => allowed.includes(x));
  return {
    severity: arr(f.severity, SEVERITIES),
    primitive: arr(f.primitive, PRIMITIVES),
    context: arr(f.context, CONTEXTS),
    hndl: f.hndl === true ? true : undefined,
    algorithm: f.algorithm ? String(f.algorithm).slice(0, 80) : '',
    text: f.text ? String(f.text).toLowerCase().slice(0, 200) : '',
  };
}

export function filterFindings(findings, filters) {
  const f = normalizeFilters(filters);
  return findings.filter((x) =>
    (!f.severity.length || f.severity.includes(x.severity)) &&
    (!f.primitive.length || f.primitive.includes(x.primitive)) &&
    (!f.context.length || f.context.includes(x.context)) &&
    (f.hndl !== true || x.hndl) &&
    (!f.algorithm || x.algorithm === f.algorithm) &&
    (!f.text || `${x.path} ${x.algorithm} ${x.ruleId} ${x.snippet}`.toLowerCase().includes(f.text)));
}

/** Formula lines with this scan's own numbers filled in. */
export function scoreExplanation(summary) {
  const d = summary.scoreDetails || { risk: 0, base: 100, pqBonus: 0, pqAlgorithms: [] };
  const sev = summary.bySeverity || {};
  const riskTerms = SEVERITIES.filter((s) => sev[s]).map((s) => `${sev[s]} x ${WEIGHTS[s]}`);
  return {
    value: summary.readinessScore,
    risk: d.risk,
    base: d.base,
    pqBonus: d.pqBonus,
    pqAlgorithms: d.pqAlgorithms || [],
    weights: WEIGHTS,
    lines: [
      `risk = ${riskTerms.length ? riskTerms.join(' + ') : '0'} = ${d.risk}`,
      `base = 100 x ${HALF_POINT} / (${HALF_POINT} + ${d.risk}) = ${d.base}`,
      `PQ bonus = min(${PQ_BONUS_MAX}, ${PQ_BONUS_PER_ALG} x ${(d.pqAlgorithms || []).length} post-quantum families in production) = ${d.pqBonus}`,
      `score = round(${d.base} + (100 - ${d.base}) x ${d.pqBonus}) = ${summary.readinessScore}`,
    ],
    weightsText: `Weights per finding: critical ${WEIGHTS.critical}, high ${WEIGHTS.high}, medium ${WEIGHTS.medium}, low ${WEIGHTS.low}. The weights are a product choice, fixed so scores are comparable between scans.`,
  };
}

function countBy(list, key) {
  const out = {};
  for (const x of list) out[x[key]] = (out[x[key]] || 0) + 1;
  return out;
}

/**
 * @param {object} scan  scanFiles() result as stored (with meta.repoId etc.)
 * @param {object|null} plan
 * @param {{ repoId: string, filters?: object, page?: number, pageSize?: number, sample?: boolean }} opts
 */
export function buildDashboard(scan, plan, opts) {
  const repoId = opts.repoId;
  const [ws, slug] = repoId.split(':');
  const meta = scan.meta || {};
  const commit = meta.commit;
  const summary = scan.summary;
  const all = [...scan.findings].sort(sortFindings);
  const filtered = filterFindings(all, opts.filters);
  const pageSize = Math.max(5, Math.min(MAX_PAGE_SIZE, Number(opts.pageSize) || 25));
  const pages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const page = Math.max(1, Math.min(pages, Number(opts.page) || 1));
  const link = (path, line) => (opts.sample ? null : fileUrl(ws, slug, commit, path, line));

  const byAlgorithm = Object.entries(summary.byAlgorithm || {}).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  const byContext = countBy(all, 'context');
  const byThreat = countBy(all, 'threat');
  const shorBroken = all.filter((f) => f.threat === 'shor-broken');
  const prodPq = (scan.pqSignals || []).filter((p) => p.context === 'production');

  return {
    sample: !!opts.sample,
    repo: {
      repoId, display: display(repoId), commit, shortCommit: commit ? String(commit).slice(0, 12) : null,
      branch: meta.branch || null, scannedAt: meta.scannedAt || null, htmlUrl: opts.sample ? null : meta.htmlUrl || `https://bitbucket.org/${ws}/${slug}`,
      fetchMethod: meta.fetchMethod || null, rulesVersion: meta.rulesVersion || null,
    },
    score: scoreExplanation(summary),
    totals: {
      findings: summary.total, hndl: summary.hndlCount, shorBroken: shorBroken.length,
      shorBrokenProduction: shorBroken.filter((f) => f.context === 'production').length,
      scannedFiles: scan.scannedFiles, skippedFiles: scan.skippedFiles,
      pqSignals: (scan.pqSignals || []).length, pqSignalsProduction: prodPq.length,
    },
    bySeverity: SEVERITIES.map((s) => ({ key: s, label: s[0].toUpperCase() + s.slice(1), count: summary.bySeverity[s] || 0 })),
    byPrimitive: PRIMITIVES.map((p) => ({ key: p, label: PRIMITIVE_LABEL[p], count: summary.byPrimitive[p] || 0 })).filter((x) => x.count),
    byAlgorithm: byAlgorithm.slice(0, 12).map(([algorithm, count]) => ({ algorithm, count })),
    otherAlgorithms: byAlgorithm.slice(12).reduce((n, [, c]) => n + c, 0),
    byFamily: familyChart(byAlgorithm),
    byContext: CONTEXTS.map((c) => ({ key: c, count: byContext[c] || 0 })),
    byThreat,
    topRisks: summary.topRisks || [],
    pqSignals: (scan.pqSignals || []).map((p) => ({ ...p, url: link(p.path, p.line), counted: p.context === 'production' })),
    pqAlgorithmsCounted: (summary.scoreDetails && summary.scoreDetails.pqAlgorithms) || [],
    truncated: meta.truncated || [],
    skippedSample: (scan.skipped || []).slice(0, 20),
    skippedByReason: scan.skippedByReason || null,
    facets: {
      severities: SEVERITIES.filter((s) => summary.bySeverity[s]),
      primitives: PRIMITIVES.filter((p) => summary.byPrimitive[p]),
      contexts: CONTEXTS.filter((c) => byContext[c]),
      algorithms: byAlgorithm.map(([a]) => a),
    },
    findings: {
      total: filtered.length, page, pages, pageSize,
      filters: normalizeFilters(opts.filters),
      items: filtered.slice((page - 1) * pageSize, page * pageSize).map((f) => ({
        id: f.id, ruleId: f.ruleId, path: f.path, line: f.line, snippet: f.snippet, language: f.language,
        algorithm: f.algorithm, primitive: f.primitive, threat: f.threat, hndl: f.hndl, severity: f.severity,
        confidence: f.confidence, context: f.context, effort: f.effort,
        replaceWith: f.recommendation && f.recommendation.replaceWith,
        hybrid: f.recommendation && f.recommendation.hybrid,
        notes: f.recommendation && f.recommendation.notes,
        references: (f.recommendation && f.recommendation.references) || [],
        url: link(f.path, f.line),
      })),
    },
    plan: plan ? summarizePlan(plan) : null,
  };
}

export function summarizePlan(plan) {
  return plan.waves.map((w) => ({ wave: w.wave, title: w.title, items: w.items.length, findings: w.items.reduce((n, i) => n + i.findingIds.length, 0) }));
}

/** Portfolio row for one repo, from a scan summary record (storage.getScanSummary) or a scan. */
export function portfolioRow(repoId, scan, job) {
  if (!scan) return { repoId, display: display(repoId), state: (job && job.state) || 'missing' };
  const s = scan.summary;
  return {
    repoId, display: display(repoId), state: (job && job.state) || 'done',
    score: s.readinessScore, total: s.total, critical: s.bySeverity.critical || 0, high: s.bySeverity.high || 0,
    hndl: s.hndlCount, pq: Number.isInteger(scan.pqProduction) ? scan.pqProduction : (scan.pqSignals || []).filter((p) => p.context === 'production').length,
    scannedAt: (scan.meta && scan.meta.scannedAt) || null, commit: scan.meta && scan.meta.commit,
  };
}

/** Algorithm family for the overview chart: "RSA-2048", "RSA (JWT RS256)" and "RSA" all count as RSA. */
export function algorithmFamily(alg) {
  const head = String(alg).split(/[ (]/)[0].replace(/-\d+$/, '');
  return head ? head[0].toUpperCase() + head.slice(1) : 'Other';
}

/** Top 6 families plus "Other", ascending, because the horizontal bar chart draws the first row at the bottom. */
function familyChart(byAlgorithm) {
  const fam = new Map();
  for (const [a, c] of byAlgorithm) fam.set(algorithmFamily(a), (fam.get(algorithmFamily(a)) || 0) + c);
  const sorted = [...fam.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  const top = sorted.slice(0, 6).map(([family, count]) => ({ family, count }));
  const rest = sorted.slice(6).reduce((n, [, c]) => n + c, 0);
  if (rest) top.push({ family: 'Other', count: rest });
  return top.reverse();
}
