// Scores the scanner against demo-repo/EXPECTED.md (recall, precision, severity, PR diff).
// Usage: node scripts/eval-demo.js [--json] [--verbose]
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanFiles, diffFindings } from '../src/scanner/index.js';

const here = dirname(fileURLToPath(import.meta.url));
const DEMO = join(here, '..', '..', 'demo-repo');
const verbose = process.argv.includes('--verbose');

function walk(dir, out = []) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p, out);
    else out.push(p);
  }
  return out;
}

const EXCLUDE = (rel) => rel === 'README.md' || rel === 'EXPECTED.md' || rel.startsWith('pr-change/');
const files = walk(DEMO)
  .map((p) => ({ path: relative(DEMO, p), content: readFileSync(p, 'utf8') }))
  .filter((f) => !EXCLUDE(f.path));

const scan = scanFiles(files, { repo: 'harbor-pay' });

// Parse EXPECTED.md tables.
const md = readFileSync(join(DEMO, 'EXPECTED.md'), 'utf8');
const rows = (prefix) =>
  md.split('\n')
    .filter((l) => l.startsWith(`| ${prefix}`))
    .map((l) => l.split('|').slice(1, -1).map((c) => c.trim().replace(/^`|`$/g, '')));

const E = rows('E').map(([id, path, line, algorithm, primitive, threat, hndl, severity, context, notes]) => ({
  id, path, line: Number(line), algorithm, primitive, severity, notes,
  optional: /OPTIONAL/.test(notes),
}));
const P = rows('P').map(([id, path, line, algorithm]) => ({ id, path, line: Number(line), algorithm }));
const N = rows('N').map(([id, path, why]) => ({ id, path, why }));

// Algorithm families. A finding only satisfies a row when the families overlap, so "some finding
// two lines away" is not enough: an ECDSA hit cannot count for an RSA row.
const FAMILY_RE = /\b(RSA|ssh-rsa|ECDSA|ECDHE?|DHE?|DSA|EC|X25519|Ed25519|3DES|SHA-1|MD5|AES-128)\b/gi;
function families(alg) {
  const out = new Set();
  for (const [, t] of String(alg).matchAll(FAMILY_RE)) {
    const u = t.toUpperCase();
    if (u === 'SSH-RSA') out.add('RSA');
    else if (u === 'ECDHE' || u === 'X25519') out.add('ECDH');
    else if (u === 'DHE') out.add('DH');
    else if (u === 'EC') { out.add('ECDSA'); out.add('ECDH'); } // a bare EC key can be either
    else out.add(u === 'ED25519' ? 'Ed25519' : u);
  }
  return out;
}
const unknownAlg = (alg) => /^unknown|unrecognized/.test(alg);
function familyOk(f, row) {
  const want = families(row.algorithm);
  if (unknownAlg(f.algorithm)) return /'unknown' is fine/.test(row.notes);
  if (!want.size) return true;
  const got = families(f.algorithm);
  return [...want].some((x) => got.has(x));
}
// Primitive compatibility. Exact matches are also counted separately. Key generation rows
// (key-material) accept the primitive the key is used for; a cipher-list "protocol" row accepts the
// key-exchange finding it is merged into (EXPECTED.md allows that merge).
const COMPAT = {
  'key-material': ['key-material', 'signature', 'encryption', 'key-exchange'],
  protocol: ['protocol', 'key-exchange'],
  'key-exchange': ['key-exchange', 'protocol'],
};
const primOk = (f, row) => !row.primitive || (COMPAT[row.primitive] || [row.primitive]).includes(f.primitive);
const matches = (f, row) => familyOk(f, row) && primOk(f, row);

const near = (f, row) => f.path === row.path && Math.abs(f.line - row.line) <= 2;
const merged = (row) => /may be merged with/.test(row.notes);

const recall = [];
const matched = new Set();
for (const row of E) {
  let hits = scan.findings.filter((f) => near(f, row) && matches(f, row));
  // "may be merged with" rows are satisfied by a finding of the same family in the same file.
  if (!hits.length && merged(row)) hits = scan.findings.filter((f) => f.path === row.path && matches(f, row));
  hits.forEach((h) => matched.add(h.id));
  recall.push({
    ...row, found: hits.length > 0,
    exactPrimitive: hits.some((h) => h.primitive === row.primitive),
    got: hits.map((h) => `${h.line}:${h.ruleId}:${h.algorithm}:${h.primitive}:${h.severity}`),
  });
}
const required = recall.filter((r) => !r.optional);
const found = required.filter((r) => r.found);
const sevOk = found.filter((r) => r.got.some((g) => g.endsWith(':' + r.severity)));

const fp = [];
for (const n of N) {
  // N04/N08/N09 name files that also hold real findings; only specific lines are traps there.
  const inFile = scan.findings.filter((f) => f.path === n.path);
  if (n.id === 'N08') fp.push(...inFile.filter((f) => /AES-128/.test(f.algorithm)).map((f) => ({ trap: n.id, f })));
  else if (n.id === 'N09') fp.push(...inFile.filter((f) => /logs|SYMMETRIC/.test(f.snippet)).map((f) => ({ trap: n.id, f })));
  else if (n.id === 'N04') fp.push(...inFile.filter((f) => f.severity !== 'low').map((f) => ({ trap: n.id, f })));
  else fp.push(...inFile.map((f) => ({ trap: n.id, f })));
}
for (const p of P) {
  scan.findings
    .filter((f) => near(f, p) && (f.severity === 'high' || f.severity === 'critical'))
    .forEach((f) => fp.push({ trap: p.id, f }));
}
const pqSeen = P.map((p) => ({ id: p.id, signal: scan.pqSignals.some((s) => s.path === p.path && Math.abs(s.line - p.line) <= 2) }));

// Unlabelled findings: they match no E row and hit no trap. The answer key says nothing about them,
// so they are reported separately and NOT counted as correct.
const fpIds = new Set(fp.map((x) => x.f.id));
const extra = scan.findings.filter((f) => !matched.has(f.id) && !fpIds.has(f.id));
const tp = scan.findings.filter((f) => matched.has(f.id) && !fpIds.has(f.id)).length;

// PR diff.
const prFile = 'services/api-gateway/src/auth/keys.ts';
const head = files.map((f) => (f.path === prFile
  ? { path: f.path, content: readFileSync(join(DEMO, 'pr-change', prFile), 'utf8') }
  : f));
const headScan = scanFiles(head, { repo: 'harbor-pay' });
const diff = diffFindings(scan.findings, headScan.findings);
const baseLine24 = scan.findings.find((f) => f.path === prFile && f.line === 24);
const headLine24 = headScan.findings.find((f) => f.path === prFile && f.line === 24);

const result = {
  note: 'Self-authored demo repo (harbor-pay); see docs/scanner-eval.md before quoting these numbers.',
  scannedFiles: scan.scannedFiles,
  findings: scan.findings.length,
  recall: { found: found.length, required: required.length, pct: +(100 * found.length / required.length).toFixed(1) },
  primitiveExact: { ok: found.filter((r) => r.exactPrimitive).length, of: found.length },
  severityMatch: { ok: sevOk.length, of: found.length },
  falsePositives: fp.length,
  // Precision over labelled findings only: matched an E row (tp) or hit a trap (fp).
  precision: { tp, labelled: tp + fp.length, pct: +(100 * tp / Math.max(1, tp + fp.length)).toFixed(1) },
  unlabelled: extra.length,
  pqSignals: pqSeen,
  readinessScore: scan.summary.readinessScore,
  truncated: scan.meta.truncated,
  pr: {
    added: diff.added.map((f) => `${f.path}:${f.line} ${f.ruleId} ${f.algorithm} ${f.severity}`),
    removed: diff.removed.map((f) => `${f.path}:${f.line} ${f.ruleId}`),
    line24IdStable: !!baseLine24 && !!headLine24 && baseLine24.id === headLine24.id,
  },
  misses: required.filter((r) => !r.found).map((r) => `${r.id} ${r.path}:${r.line} ${r.algorithm}`),
  primitiveMismatches: found.filter((r) => !r.exactPrimitive).map((r) => `${r.id} want ${r.primitive} got ${r.got.join(',')}`),
  severityMismatches: found.filter((r) => !sevOk.includes(r)).map((r) => `${r.id} want ${r.severity} got ${r.got.join(',')}`),
  fpList: fp.map(({ trap, f }) => `${trap} ${f.path}:${f.line} ${f.ruleId} ${f.severity}`),
  unlabelledList: verbose ? extra.map((f) => `${f.path}:${f.line} ${f.ruleId} ${f.algorithm} ${f.severity}`) : undefined,
};
console.log(JSON.stringify(result, null, 2));
