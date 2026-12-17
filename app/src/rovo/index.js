// Agent tools for PQ Ready. Pure ESM, no platform imports.
//
// Each tool is `async (input, ctx) => { text, data }`:
//   input: plain object matching TOOL_SCHEMAS[name].inputSchema (JSON Schema, MCP-style)
//   ctx:   { store: { get(key) }, keys?: DEFAULT_KEYS override }
//   text:  plain-language markdown an agent can quote to a person
//   data:  structured result for agents that want to reason over it
// A host (MCP server, CLI, Forge resolver) only has to adapt its request shape to `input`.

import { scanFiles, buildMigrationPlan } from '../scanner/index.js';
import { explain } from './explain.js';
import { loadScan, DEFAULT_KEYS } from './store.js';

export { memoryStore, DEFAULT_KEYS, loadScan } from './store.js';
export { explain } from './explain.js';

const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const PRIMITIVES = ['key-exchange', 'signature', 'encryption', 'hash', 'protocol', 'key-material', 'certificate'];
const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3 };
const MAX_SNIPPET_BYTES = 100 * 1024;
const DEFAULT_LIMIT = 20;
const MAX_LIMIT = 100;

const LANG_EXT = {
  js: 'js', javascript: 'js', ts: 'ts', typescript: 'ts', py: 'py', python: 'py', java: 'java', kotlin: 'kt',
  go: 'go', cs: 'cs', csharp: 'cs', rb: 'rb', ruby: 'rb', php: 'php', rust: 'rs', c: 'c', cpp: 'cpp',
  swift: 'swift', shell: 'sh', bash: 'sh', yaml: 'yaml', json: 'json', terraform: 'tf', toml: 'toml',
  pem: 'pem', xml: 'xml', 'c#': 'cs', 'c++': 'cpp', kt: 'kt', sh: 'sh', tf: 'tf', yml: 'yaml',
};
const CONFIG_NAMES = {
  nginx: 'nginx.conf', apache: 'httpd.conf', sshd: 'sshd_config', ssh: 'sshd_config', openssl: 'openssl.cnf',
  dockerfile: 'Dockerfile', docker: 'Dockerfile',
};

/**
 * Candidate file names for a snippet with no language or filename, from cheap token checks.
 * More than one can match; an empty result means "try every parser".
 */
const SNIFF = [
  ['snippet.py', /^\s*(?:import \w[\w.]*\s*$|from [\w.]+ import |def \w+\(.*\)\s*(?:->[^:]+)?:)|\bhashlib\.|\bCrypto\.|\bcryptography\.hazmat/m],
  ['snippet.go', /^\s*package \w+\s*$|^\s*func [\w(]|\w+ := |\bcrypto\/(?:tls|rsa|ecdsa|ecdh|x509)"/m],
  ['snippet.java', /\bimport javax?\.|\b(?:public|private|protected) (?:static )?(?:final )?[\w<>[\]]+ \w+\s*[;(=]|\bKeyPairGenerator\.|\bCipher\.getInstance/],
  ['snippet.kt', /^\s*(?:fun|val|var) \w+|\bKeyProperties\./m],
  ['snippet.cs', /^\s*using System|\bnamespace \w|\bvar \w+ = new \w|\b(?:RSA|ECDsa|ECDiffieHellman)\.Create\(/m],
  ['snippet.rb', /\bOpenSSL::|^\s*require ['"]|^\s*end\s*$/m],
  ['snippet.php', /<\?php|\bopenssl_\w+\(|\$\w+\s*=/],
  ['snippet.rs', /\bfn \w+\s*[(<]|\blet mut\b|^\s*use \w+::/m],
  ['snippet.c', /#include\s*[<"]|\bEVP_\w+\(|\bSSL_CTX_\w+\(/],
  ['snippet.swift', /\bimport (?:Foundation|CryptoKit|Security)\b|\bguard let\b|\bkSecAttr\w+/],
  ['snippet.js', /\brequire\(|^\s*import [\s\S]*? from ['"]|\b(?:const|let) \w+ = |\bcrypto\.(?:subtle|create\w+|generateKeyPair)/m],
  ['Dockerfile', /^\s*(?:FROM|RUN) \S/m],
  ['snippet.sh', /^\s*(?:openssl|ssh-keygen) /m],
  ['nginx.conf', /^\s*ssl_\w+\s/m],
  ['httpd.conf', /^\s*SSL\w+\s/m],
  ['sshd_config', /^\s*(?:KexAlgorithms|HostKey|HostKeyAlgorithms|PubkeyAcceptedAlgorithms)\b/m],
  ['snippet.yaml', /^\s*[\w.-]+:\s+\S/m],
  ['snippet.tf', /^\s*resource\s+"\w+"/m],
];
const ALL_PARSERS = ['snippet.js', 'snippet.py', 'snippet.java', 'snippet.go', 'snippet.cs', 'snippet.rb', 'snippet.php', 'snippet.rs', 'snippet.c', 'snippet.swift', 'snippet.sh', 'nginx.conf', 'sshd_config', 'snippet.yaml', 'snippet.tf'];

export function guessSnippetFiles(code) {
  const hits = SNIFF.filter(([, re]) => re.test(code)).map(([name]) => name);
  return hits.length ? hits : ALL_PARSERS;
}

function noScan(repo, repos) {
  const text = repo
    ? `No scan stored for ${repo} yet. Run a scan first.${repos.length ? ` Scanned repos: ${repos.join(', ')}.` : ''}`
    : 'No scans stored yet. Run a scan first.';
  return { text, data: { repo: repo || null, repos, found: false } };
}

function bySeverity(a, b) {
  return (SEV_RANK[a.severity] - SEV_RANK[b.severity]) || (Number(b.hndl) - Number(a.hndl)) || a.path.localeCompare(b.path) || a.line - b.line;
}

function brief(f) {
  return {
    id: f.id, path: f.path, line: f.line, algorithm: f.algorithm, primitive: f.primitive, severity: f.severity,
    hndl: f.hndl, context: f.context, confidence: f.confidence, replaceWith: f.recommendation && f.recommendation.replaceWith,
  };
}

function line(f) {
  return `- ${f.severity.toUpperCase()}${f.hndl ? ' (HNDL)' : ''}: ${f.algorithm} ${f.primitive} at \`${f.path}:${f.line}\` [${f.id}], replace with ${f.recommendation ? f.recommendation.replaceWith : 'n/a'}`;
}

function clampLimit(n) {
  const v = Number.isInteger(n) ? n : DEFAULT_LIMIT;
  return Math.max(1, Math.min(MAX_LIMIT, v));
}

/** Readiness score, counts and the top risks for one repo. */
export async function scanSummary(input = {}, ctx = {}) {
  const { repo, scan, repos, note } = await loadScan(ctx.store, input.repo, ctx.keys || DEFAULT_KEYS);
  if (!scan) return noScan(repo, repos);
  const s = scan.summary;
  const pq = (scan.pqSignals || []).map((p) => p.algorithm);
  const pqAlgs = [...new Set(pq)];
  const sev = SEVERITIES.map((k) => `${k} ${s.bySeverity[k] || 0}`).join(', ');
  const top = [...scan.findings].sort(bySeverity).slice(0, 5);
  const d = s.scoreDetails;
  const details = d
    ? ` Score = base ${d.base} + (100 - ${d.base}) x PQ bonus ${d.pqBonus} = ${s.readinessScore} after rounding (formula in app/src/scanner/README.md).`
    : '';
  const cut = (scan.meta && scan.meta.truncated) || [];
  const truncNote = cut.length
    ? `Incomplete: ${cut.length} rule${cut.length === 1 ? '' : 's'} hit the per-file match cap (${[...new Set(cut.map((t) => t.path))].slice(0, 3).join(', ')}), so the real count is higher and the score is optimistic.`
    : null;
  const text = [
    note,
    `**${repo}**${scan.meta && scan.meta.commit ? ` at ${scan.meta.commit}` : ''}: readiness score ${s.readinessScore}/100.${details}`,
    `${s.total} quantum-vulnerable or weak crypto findings in ${scan.scannedFiles} files (${sev}). ${s.hndlCount} are exposed to harvest-now-decrypt-later.`,
    pqAlgs.length ? `Post-quantum crypto already in use: ${pqAlgs.join(', ')}.` : 'No post-quantum crypto detected yet.',
    truncNote,
    top.length ? '\n**Top risks:**\n' + top.map(line).join('\n') : null,
  ].filter(Boolean).join('\n');
  return {
    text,
    data: {
      repo, repos, found: true, scannedFiles: scan.scannedFiles, skippedFiles: scan.skippedFiles,
      summary: s, pqAlgorithms: pqAlgs, topRisks: top.map(brief), meta: scan.meta || null, truncated: cut,
    },
  };
}

/** Findings filtered by severity, primitive, path prefix/substring, HNDL and context. */
export async function listFindings(input = {}, ctx = {}) {
  const { repo, scan, repos, note } = await loadScan(ctx.store, input.repo, ctx.keys || DEFAULT_KEYS);
  if (!scan) return noScan(repo, repos);
  const sevs = [].concat(input.severity || []).map((s) => String(s).toLowerCase());
  const prims = [].concat(input.primitive || []).map((s) => String(s).toLowerCase());
  const path = input.path ? String(input.path).toLowerCase() : '';
  let list = scan.findings.filter((f) =>
    (!sevs.length || sevs.includes(f.severity)) &&
    (!prims.length || prims.includes(f.primitive)) &&
    (!path || f.path.toLowerCase().includes(path)) &&
    (typeof input.hndl !== 'boolean' || f.hndl === input.hndl) &&
    (!input.context || f.context === input.context));
  list.sort(bySeverity);
  const total = list.length;
  const limit = clampLimit(input.limit);
  list = list.slice(0, limit);
  const filters = [sevs.length && `severity ${sevs.join('/')}`, prims.length && `primitive ${prims.join('/')}`,
    path && `path contains "${input.path}"`, typeof input.hndl === 'boolean' && `hndl ${input.hndl}`,
    input.context && `context ${input.context}`].filter(Boolean);
  const head = `${total} finding${total === 1 ? '' : 's'} in ${repo}${filters.length ? ` matching ${filters.join(', ')}` : ''}${total > limit ? `, showing the first ${limit}` : ''}.`;
  return {
    text: [note, head, ...list.map(line)].filter(Boolean).join('\n'),
    data: { repo, total, returned: list.length, findings: list.map(brief) },
  };
}

/** Plain-language explanation of one finding, by id. */
export async function explainFinding(input = {}, ctx = {}) {
  if (!input.findingId) return { text: 'Give a findingId (from listFindings or scanSummary).', data: { found: false } };
  const { repo, scan, repos } = await loadScan(ctx.store, input.repo, ctx.keys || DEFAULT_KEYS);
  if (!scan) return noScan(repo, repos);
  const f = scan.findings.find((x) => x.id === input.findingId);
  if (!f) return { text: `No finding ${input.findingId} in the latest scan of ${repo}. It may have been fixed; run listFindings for current ids.`, data: { repo, found: false } };
  const e = explain(f);
  return { text: e.text, data: { repo, found: true, finding: f, explanation: e } };
}

/** Migration plan (stored, or rebuilt from the latest scan), optionally one wave. */
export async function migrationPlan(input = {}, ctx = {}) {
  const keys = ctx.keys || DEFAULT_KEYS;
  const { repo, scan, repos, note } = await loadScan(ctx.store, input.repo, keys);
  if (!scan) return noScan(repo, repos);
  const plan = (await ctx.store.get(keys.plan(repo))) || buildMigrationPlan(scan.findings);
  const waves = input.wave ? plan.waves.filter((w) => w.wave === Number(input.wave)) : plan.waves;
  const limit = clampLimit(input.limit);
  const parts = [note];
  for (const w of waves) {
    parts.push(`**${w.title}** (${w.items.length} item${w.items.length === 1 ? '' : 's'})`, w.rationale);
    for (const it of w.items.slice(0, limit)) parts.push(`- [${it.priority}, effort ${it.effort}] ${it.title} (${it.findingIds.length} finding${it.findingIds.length === 1 ? '' : 's'}, key ${it.key})`);
    if (w.items.length > limit) parts.push(`- ...and ${w.items.length - limit} more`);
  }
  if (!waves.length || waves.every((w) => !w.items.length)) parts.push('Nothing to migrate in this selection.');
  return { text: parts.filter(Boolean).join('\n'), data: { repo, waves } };
}

/**
 * Scans a pasted snippet in memory. Nothing is stored or logged.
 * `language` or `filename` picks the parser (e.g. "python", "nginx", "sshd_config").
 */
export async function checkSnippet(input = {}) {
  const code = typeof input.code === 'string' ? input.code : '';
  if (!code.trim()) return { text: 'Paste some code or config in `code`.', data: { findings: [], pqSignals: [] } };
  if (Buffer.byteLength(code, 'utf8') > MAX_SNIPPET_BYTES) {
    return { text: `That snippet is over ${MAX_SNIPPET_BYTES / 1024} KiB. Paste a smaller piece.`, data: { findings: [], pqSignals: [], tooLarge: true } };
  }
  const lang = input.language ? String(input.language).toLowerCase().trim() : '';
  let names;
  let guessed = false;
  if (input.filename) names = [String(input.filename).replace(/^.*[\\/]/, '')];
  else if (CONFIG_NAMES[lang]) names = [CONFIG_NAMES[lang]];
  else if (LANG_EXT[lang]) names = [`snippet.${LANG_EXT[lang]}`];
  else {
    // No (known) language: sniff the snippet and run every plausible parser, then merge.
    names = guessSnippetFiles(code);
    guessed = true;
  }
  const findings = [];
  const pq = [];
  const seenF = new Set();
  const seenP = new Set();
  const run = (list) => {
    for (const name of list) {
      const res = scanFiles([{ path: `snippet/${name}`, content: code }]);
      for (const f of res.findings) {
        const k = `${f.line}|${f.ruleId}|${f.algorithm}`;
        if (!seenF.has(k)) { seenF.add(k); findings.push(f); }
      }
      for (const p of res.pqSignals || []) {
        const k = `${p.line}|${p.algorithm}`;
        if (!seenP.has(k)) { seenP.add(k); pq.push(p); }
      }
    }
  };
  run(names);
  // A file name no parser knows (site.txt, a typo) finds nothing: fall back to sniffing the code.
  let fellBack = false;
  if (input.filename && !findings.length && !pq.length) {
    const guesses = guessSnippetFiles(code).filter((n) => n !== names[0]);
    run(guesses);
    fellBack = findings.length > 0 || pq.length > 0;
    if (fellBack) names = guesses;
  }
  findings.sort(bySeverity);
  const filename = names.length === 1 ? names[0] : names.join(', ');
  const readAs = fellBack
    ? `${input.filename} not recognised, read as ${filename}`
    : guessed
    ? names.length === ALL_PARSERS.length
      ? 'no language given and none recognised, so every parser was tried'
      : `no language given, read as ${filename}`
    : `read as ${filename}`;
  const out = [];
  if (!findings.length) out.push(`No quantum-vulnerable or weak crypto found in this snippet (${readAs}; set language or filename if that is wrong).`);
  else {
    out.push(`${findings.length} finding${findings.length === 1 ? '' : 's'} (${readAs}):`);
    for (const f of findings) {
      const e = explain(f);
      out.push(`- Line ${f.line}: ${f.algorithm} ${f.primitive}, ${f.severity}${f.hndl ? ', HNDL exposed' : ''}. Fix: ${e.replaceWith}.`, `  After: \`${e.hint.after}\``);
    }
  }
  if (pq.length) out.push(`Post-quantum crypto already here: ${[...new Set(pq.map((p) => p.algorithm))].join(', ')}.`);
  out.push('This snippet was scanned in memory and not stored.');
  return {
    text: out.join('\n'),
    data: {
      filename,
      parsers: names,
      languageGuessed: guessed,
      findings: findings.map((f) => ({ ...brief(f), snippet: f.snippet, threat: f.threat, recommendation: f.recommendation })),
      pqSignals: pq.map((p) => ({ line: p.line, algorithm: p.algorithm, ruleId: p.ruleId })),
      stored: false,
    },
  };
}

const repoProp = { type: 'string', description: 'Repository identifier as stored by the scan. Omit to use the most recently indexed repo (the last entry of the index) that has a stored scan.' };

/** MCP-style tool definitions (name, description, JSON Schema input). */
export const TOOL_SCHEMAS = {
  scanSummary: {
    description: 'Post-quantum readiness of a scanned repository: score 0-100 with its formula, counts by severity, harvest-now-decrypt-later exposure, PQ algorithms already in use and the top 5 risks.',
    inputSchema: { type: 'object', properties: { repo: repoProp }, additionalProperties: false },
  },
  listFindings: {
    description: 'List quantum-vulnerable or weak crypto findings, most severe first. Filter by severity, primitive, path substring, HNDL exposure or code context.',
    inputSchema: {
      type: 'object',
      properties: {
        repo: repoProp,
        severity: { type: 'array', items: { type: 'string', enum: SEVERITIES } },
        primitive: { type: 'array', items: { type: 'string', enum: PRIMITIVES } },
        path: { type: 'string', description: 'Case-insensitive substring of the file path, e.g. "api-gateway/".' },
        hndl: { type: 'boolean', description: 'true = only findings exposed to harvest-now-decrypt-later.' },
        context: { type: 'string', enum: ['production', 'test', 'vendor', 'docs'] },
        limit: { type: 'integer', minimum: 1, maximum: MAX_LIMIT, default: DEFAULT_LIMIT },
      },
      additionalProperties: false,
    },
  },
  explainFinding: {
    description: "Explain one finding in plain language: why Shor's or Grover's algorithm (or a classical attack) breaks it, whether it is exposed to harvest-now-decrypt-later, the NIST replacement (FIPS 203/204/205) and a before/after code hint.",
    inputSchema: {
      type: 'object',
      properties: { repo: repoProp, findingId: { type: 'string', description: 'Finding id from listFindings or scanSummary.' } },
      required: ['findingId'],
      additionalProperties: false,
    },
  },
  migrationPlan: {
    description: 'Prioritized migration plan in 3 waves: 1 = stop harvest-now-decrypt-later exposure, 2 = signatures, certificates and tokens, 3 = hashes, tests and hygiene. Each item is one actionable change.',
    inputSchema: {
      type: 'object',
      properties: { repo: repoProp, wave: { type: 'integer', enum: [1, 2, 3] }, limit: { type: 'integer', minimum: 1, maximum: MAX_LIMIT, default: DEFAULT_LIMIT } },
      additionalProperties: false,
    },
  },
  checkSnippet: {
    description: 'Scan a pasted code or config snippet for quantum-vulnerable crypto. Runs in memory, nothing is stored. Set language or filename so the right rules apply; without them the language is guessed from the code and every plausible parser runs.',
    inputSchema: {
      type: 'object',
      properties: {
        code: { type: 'string', maxLength: MAX_SNIPPET_BYTES },
        language: { type: 'string', description: 'e.g. javascript, typescript, python, java, kotlin, go, csharp, ruby, php, rust, c, swift, shell, dockerfile, yaml, terraform, nginx, apache, sshd, openssl, pem.' },
        filename: { type: 'string', description: 'Optional file name, e.g. "nginx.conf" or "main.go". Overrides language.' },
      },
      required: ['code'],
      additionalProperties: false,
    },
  },
};

export const TOOLS = { scanSummary, listFindings, explainFinding, migrationPlan, checkSnippet };
