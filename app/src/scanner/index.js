// PQ Ready scanner: public API (see SPEC.md "Scanner contract"). Pure ESM, no Forge imports.

/**
 * @typedef {Object} Finding
 * @property {string} id
 * @property {string} ruleId
 * @property {string} path
 * @property {number} line
 * @property {string} snippet
 * @property {string} language
 * @property {string} algorithm
 * @property {'key-exchange'|'signature'|'encryption'|'hash'|'protocol'|'key-material'|'certificate'} primitive
 * @property {'shor-broken'|'grover-weakened'|'classically-weak'} threat
 * @property {boolean} hndl
 * @property {'critical'|'high'|'medium'|'low'} severity
 * @property {'high'|'medium'|'low'} confidence
 * @property {'production'|'test'|'vendor'|'docs'} context
 * @property {{replaceWith: string, hybrid?: string, notes: string, references: string[]}} recommendation
 * @property {'S'|'M'|'L'} effort
 */

export { scanFiles, RULES_VERSION } from './scan.js';
export { buildMigrationPlan, waveOf, changeFamily } from './plan.js';
export { toCBOM } from './cbom.js';
export { diffFindings, fingerprint } from './diff.js';
export { readiness, deriveSeverity, WEIGHTS, HALF_POINT } from './score.js';
export { classifyContext, detectLanguage } from './files.js';
