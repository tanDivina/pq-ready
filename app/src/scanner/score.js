// Severity derivation, summary and readiness score. The formulas here are documented in README.md;
// keep both in sync.
import { SEVERITIES, PRIMITIVES } from './util.js';

const LEVEL = { critical: 4, high: 3, medium: 2, low: 1 };
const NAME = { 4: 'critical', 3: 'high', 2: 'medium', 1: 'low' };

export const CONTEXT_ADJUST = { production: 0, vendor: -1, test: -2, docs: -2 };
export const CONFIDENCE_ADJUST = { high: 0, medium: 0, low: -1 };

/**
 * severity = clamp(base(threat, hndl, primitive) + context + confidence, low..critical),
 * then optional per-rule floor/cap.
 *   base: shor-broken + hndl = 4, shor-broken = 3, classically-weak = 3 (hash: 2), grover-weakened = 1
 */
export function baseLevel(threat, hndl, primitive) {
  if (threat === 'shor-broken') return hndl ? 4 : 3;
  if (threat === 'classically-weak') return primitive === 'hash' ? 2 : 3;
  return 1;
}

export function deriveSeverity({ threat, hndl, primitive, context, confidence }, { minSeverity, maxSeverity } = {}) {
  let lvl = baseLevel(threat, hndl, primitive) + (CONTEXT_ADJUST[context] ?? 0) + (CONFIDENCE_ADJUST[confidence] ?? 0);
  lvl = Math.max(1, Math.min(4, lvl));
  if (minSeverity && context === 'production') lvl = Math.max(lvl, LEVEL[minSeverity]);
  if (maxSeverity) lvl = Math.min(lvl, LEVEL[maxSeverity]);
  return NAME[lvl];
}

/** Canonical PQ algorithm name for the bonus: 'ML-DSA-65 (AWS KMS)' -> 'ML-DSA-65', any library -> 'PQ library'. */
export function pqFamily(alg) {
  const a = String(alg).replace(/ \(.*\)$/, '');
  return a.startsWith('PQ library') ? 'PQ library' : a;
}

/** Weights used by the readiness score. */
export const WEIGHTS = { critical: 8, high: 4, medium: 1.5, low: 0.25 };
/** Risk at which the base score is 50. */
export const HALF_POINT = 50;
export const PQ_BONUS_PER_ALG = 0.05;
export const PQ_BONUS_MAX = 0.15;

/**
 * readinessScore (0..100)
 *   risk  = sum of WEIGHTS[severity] over findings
 *   base  = 100 * HALF_POINT / (HALF_POINT + risk)
 *   bonus = min(PQ_BONUS_MAX, PQ_BONUS_PER_ALG * distinct PQ algorithm families in production code)
 *           where one source line counts at most once (a single KexAlgorithms or groups line that
 *           lists two PQ options is one decision, not two)
 *   score = round(base + (100 - base) * bonus)
 */
export function readiness(findings, pqSignals = []) {
  const risk = findings.reduce((s, f) => s + (WEIGHTS[f.severity] || 0), 0);
  const base = (100 * HALF_POINT) / (HALF_POINT + risk);
  const perLine = new Map();
  pqSignals.forEach((s, i) => {
    if (s.context !== 'production') return;
    const k = s.path && s.line ? `${s.path}:${s.line}` : `#${i}`;
    if (!perLine.has(k)) perLine.set(k, pqFamily(s.algorithm));
  });
  const pqAlgs = new Set(perLine.values());
  const bonus = Math.min(PQ_BONUS_MAX, PQ_BONUS_PER_ALG * pqAlgs.size);
  return { score: Math.round(base + (100 - base) * bonus), risk, base, bonus, pqAlgorithms: [...pqAlgs].sort() };
}

function moduleOf(path) {
  const parts = path.split('/');
  if (parts.length <= 1) return '(root)';
  if (/^(services|packages|apps|libs|modules|cmd|components|projects|plugins)$/i.test(parts[0]) && parts.length > 2) return `${parts[0]}/${parts[1]}`;
  return parts[0];
}
export { moduleOf };

/** Builds the Summary object from the contract. */
export function summarize(findings, pqSignals = []) {
  const bySeverity = Object.fromEntries(SEVERITIES.map((s) => [s, 0]));
  const byPrimitive = Object.fromEntries(PRIMITIVES.map((p) => [p, 0]));
  const byAlgorithm = {};
  let hndlCount = 0;
  for (const f of findings) {
    bySeverity[f.severity]++;
    byPrimitive[f.primitive] = (byPrimitive[f.primitive] || 0) + 1;
    byAlgorithm[f.algorithm] = (byAlgorithm[f.algorithm] || 0) + 1;
    if (f.hndl) hndlCount++;
  }
  const r = readiness(findings, pqSignals);
  return {
    total: findings.length,
    bySeverity,
    byPrimitive,
    byAlgorithm,
    hndlCount,
    readinessScore: r.score,
    topRisks: topRisks(findings),
    // Additive fields (see SPEC.md Contract notes): how the score was computed.
    scoreDetails: { risk: Math.round(r.risk * 100) / 100, base: Math.round(r.base * 10) / 10, pqBonus: r.bonus, pqAlgorithms: r.pqAlgorithms },
  };
}

const PRIM_LABEL = {
  'key-exchange': 'key exchange',
  encryption: 'encryption',
  signature: 'signatures',
  hash: 'hashing',
  protocol: 'TLS protocol settings',
  'key-material': 'committed key material',
  certificate: 'certificates',
};

/** Up to 5 human-readable risk lines, worst first. */
export function topRisks(findings, max = 5) {
  const groups = new Map();
  for (const f of findings) {
    const k = `${f.severity}|${f.primitive}|${f.algorithm.split(' (')[0]}|${moduleOf(f.path)}`;
    const g = groups.get(k) || { sev: f.severity, prim: f.primitive, alg: f.algorithm.split(' (')[0], mod: moduleOf(f.path), n: 0, hndl: false, ctx: f.context };
    g.n++;
    g.hndl = g.hndl || f.hndl;
    groups.set(k, g);
  }
  return [...groups.values()]
    .sort((a, b) => LEVEL[b.sev] - LEVEL[a.sev] || Number(b.hndl) - Number(a.hndl) || b.n - a.n)
    .slice(0, max)
    .map((g) => `${g.alg} ${PRIM_LABEL[g.prim] || g.prim} in ${g.mod}: ${g.sev}${g.hndl ? ', exposed to harvest now, decrypt later' : ''}${g.n > 1 ? `, ${g.n} places` : ''}${g.ctx !== 'production' ? `, ${g.ctx} code` : ''}`);
}
