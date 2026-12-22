// Core scan loop: triage files, run rules, parse PEM blocks, build findings.
import { RULES, PQ_RULES, rulesFor } from './rules.js';
import { recommendation, RECS } from './recommendations.js';
import { detectLanguage, classifyContext, skipReason, extOf, KEYSTORE_EXT, CERT_BINARY_EXT, DEFAULT_MAX_FILE_BYTES } from './files.js';
import { identifyPem, hasPemBody, PEM_RE } from './pem.js';
import { LineIndex, makeSnippet, isCommentLine, stableHash, blockCommentRanges, inRanges } from './util.js';
import { deriveSeverity, summarize } from './score.js';

const ruleCache = new Map();
function cachedRules(lang) {
  if (!ruleCache.has(lang)) ruleCache.set(lang, { rules: rulesFor(lang, RULES), pq: rulesFor(lang, PQ_RULES) });
  return ruleCache.get(lang);
}

function hintHit(lower, hints) {
  if (!hints || !hints.length) return true;
  for (const h of hints) if (lower.includes(h)) return true;
  return false;
}

function family(alg) {
  return String(alg).split(/[\s(-]/)[0].toUpperCase();
}

const CONF_RANK = { high: 3, medium: 2, low: 1 };

/** Build a full Finding from a raw match result. */
function makeFinding(raw, file) {
  const rec = raw.rec || 'sig';
  const confidence = raw.comment ? 'low' : raw.conf || 'high';
  const f = {
    id: stableHash(`${raw.ruleId}|${file.path}|${raw.line}|${raw.snippet}`),
    ruleId: raw.ruleId,
    path: file.path,
    line: raw.line,
    snippet: raw.snippet,
    language: file.lang,
    algorithm: raw.alg,
    primitive: raw.prim,
    threat: raw.threat,
    hndl: !!raw.hndl,
    severity: 'low',
    confidence,
    context: file.context,
    recommendation: recommendation(rec),
    effort: raw.effort || RECS[rec].effort,
  };
  f.severity = deriveSeverity(f, { minSeverity: raw.minSeverity, maxSeverity: raw.maxSeverity });
  return f;
}

function scanPem(file, idx, out, pqOut) {
  PEM_RE.lastIndex = 0;
  let m;
  while ((m = PEM_RE.exec(file.content))) {
    const type = m[1];
    if (!hasPemBody(m[2])) continue; // header and footer strings in code, no key between them
    const line = idx.lineOf(m.index);
    const info = identifyPem(type, m[2]);
    const snippet = `-----BEGIN ${type}----- [${info.kind === 'certificate' ? 'certificate body' : 'key body'} redacted]`;
    if (info.pq && info.kind === 'private-key') {
      // A committed post-quantum private key is not quantum-broken, it is a leaked secret. Report
      // it as key material with threat 'classically-weak' (exploitable today, no quantum computer
      // needed) and do not count it as a PQ win.
      out.push({
        ruleId: 'pem-private-key', line, snippet, alg: info.label, prim: 'key-material', threat: 'classically-weak',
        hndl: false, rec: 'keymat', conf: 'high', minSeverity: 'critical',
      });
      continue;
    }
    if (info.pq) {
      pqOut.push({ ruleId: 'pq-pem', line, algorithm: info.label, snippet });
      continue;
    }
    if (info.kind === 'private-key') {
      const kex = /^(DH|X25519|X448)/.test(info.label);
      out.push({
        ruleId: 'pem-private-key', line, snippet, alg: info.label === 'unknown' ? 'private key (unrecognized)' : info.label,
        prim: 'key-material', threat: 'shor-broken', hndl: kex, rec: 'keymat',
        conf: info.family === 'unknown' ? 'medium' : 'high', minSeverity: 'critical',
      });
    } else if (info.kind === 'certificate' || info.kind === 'csr') {
      out.push({ ruleId: info.kind === 'csr' ? 'pem-csr' : 'pem-certificate', line, snippet, alg: info.label, prim: 'certificate', threat: 'shor-broken', hndl: false, rec: 'cert', conf: info.family === 'unknown' ? 'low' : 'high' });
      if (info.sigAlg && /^(sha1|md5)With|ecdsa-with-SHA1$/.test(info.sigAlg))
        out.push({ ruleId: 'cert-weak-signature-hash', line, snippet, alg: info.sigAlg.startsWith('md5') ? 'MD5' : 'SHA-1', prim: 'hash', threat: 'classically-weak', hndl: false, rec: 'hash' });
    } else if (info.kind === 'public-key') {
      out.push({ ruleId: 'pem-public-key', line, snippet, alg: info.label, prim: 'key-material', threat: 'shor-broken', hndl: /^(DH|X25519|X448)/.test(info.label), rec: /^(DH|X25519|X448)/.test(info.label) ? 'kex' : 'sig', conf: info.family === 'unknown' ? 'low' : 'high' });
    } else if (info.kind === 'params' && info.family === 'DH') {
      out.push({ ruleId: 'dh-params', line, snippet, alg: info.label, prim: 'key-exchange', threat: 'shor-broken', hndl: true, rec: 'kex' });
    }
  }
}

/**
 * Scan one file. Returns raw findings (not yet deduped) and PQ signals.
 */
export const MATCH_CAP = 500;
export const PQ_MATCH_CAP = 200;

function scanOne(file) {
  const { content, lang } = file;
  const lower = content.toLowerCase();
  const idx = new LineIndex(content);
  const out = [];
  const pqOut = [];
  const truncated = [];
  let blocks = null;
  const inBlock = (i) => {
    if (!blocks) blocks = blockCommentRanges(content, lang);
    return blocks.length > 0 && inRanges(blocks, i);
  };

  if (content.includes('-----BEGIN ')) scanPem(file, idx, out, pqOut);
  // PEM bodies are base64; never let code rules match inside them.
  const pemRanges = [];
  if (out.length || pqOut.length) {
    PEM_RE.lastIndex = 0;
    let pm;
    while ((pm = PEM_RE.exec(content))) if (hasPemBody(pm[2])) pemRanges.push([pm.index, pm.index + pm[0].length]);
  }
  const inPem = (i) => pemRanges.some(([a, b]) => i >= a && i < b);

  const { rules, pq } = cachedRules(lang);
  const fallbacks = [];
  const names = new Set(); // findings from a bare algorithm name: these never hide a fallback
  for (const r of rules) {
    if (!hintHit(lower, r.hints)) continue;
    if (r.guard && !r.guard(content)) continue;
    r.re.lastIndex = 0;
    let m;
    let guardCount = 0;
    while ((m = r.re.exec(content))) {
      if (m[0].length === 0) {
        r.re.lastIndex++;
        continue;
      }
      if (++guardCount > MATCH_CAP) {
        // Pathological or generated file: stop, but say so instead of under-reporting silently.
        truncated.push({ path: file.path, rule: r.id, cap: MATCH_CAP });
        break;
      }
      if (inPem(m.index)) continue;
      const matchStart = m.index + (m[0].length - m[0].trimStart().length);
      const line = idx.lineOf(matchStart);
      const lineText = idx.lineText(line);
      const ctx = {
        text: content,
        lower,
        lang,
        path: file.path,
        lineText,
        after: (n) => content.slice(m.index, m.index + n),
        around: (n) => content.slice(Math.max(0, m.index - n), m.index + n),
      };
      let results;
      if (r.emit) {
        results = r.emit(m, ctx);
        if (!results) continue;
        if (!Array.isArray(results)) results = [results];
      } else {
        results = [{}];
      }
      const comment = isCommentLine(lineText, lang) || inBlock(matchStart);
      if (comment && r.skipComments) continue; // rules that match a bare name, not a call
      for (const res of results) {
        if (!res) continue;
        const raw = {
          ruleId: res.ruleId || r.id,
          alg: res.alg || (typeof r.alg === 'function' ? r.alg(m, ctx) : r.alg),
          prim: res.prim || r.prim,
          threat: res.threat || r.threat,
          hndl: res.hndl ?? r.hndl,
          rec: res.rec || r.rec,
          conf: res.conf || r.conf,
          effort: res.effort || r.effort,
          minSeverity: res.minSeverity || r.minSeverity,
          maxSeverity: res.maxSeverity || r.maxSeverity,
          line,
          snippet: makeSnippet(lineText, matchStart - idx.lineStart(line)),
          comment,
        };
        if (!raw.alg) continue;
        if (r.nameOnly) names.add(raw);
        (r.fallback ? fallbacks : out).push(raw);
      }
    }
  }

  // Fallback rules (imports, generic library markers) only fire when nothing more specific
  // found the same algorithm family in this file.
  if (fallbacks.length) {
    const fams = new Set(out.filter((o) => !names.has(o)).map((o) => family(o.alg)));
    for (const fb of fallbacks) if (!fams.has(family(fb.alg))) out.push(fb);
  }

  // PQ signals (never from comments)
  for (const r of pq) {
    if (!hintHit(lower, r.hints)) continue;
    r.re.lastIndex = 0;
    let m;
    let n = 0;
    while ((m = r.re.exec(content))) {
      if (++n > PQ_MATCH_CAP) {
        truncated.push({ path: file.path, rule: r.id, cap: PQ_MATCH_CAP });
        break;
      }
      if (inPem(m.index)) continue;
      // A removed algorithm ('-mlkem768x25519-sha256', '!X25519MLKEM768') is not a PQ win.
      if (isNegated(content, m.index)) continue;
      const line = idx.lineOf(m.index);
      const lineText = idx.lineText(line);
      if (isCommentLine(lineText, lang) || inBlock(m.index)) continue;
      if (/^[ \t]*KexAlgorithms[ \t=]+-/i.test(lineText)) continue; // OpenSSH: a leading '-' removes the whole list
      pqOut.push({ ruleId: r.id, line, algorithm: r.alg(m), snippet: makeSnippet(lineText, m.index - idx.lineStart(line)) });
    }
  }
  return { raw: out, pq: pqOut, truncated };
}

/** True when the match is a list entry prefixed with '-' or '!' (removed from the list). */
function isNegated(content, i) {
  const c = content[i - 1];
  if (c === '!') return true;
  return c === '-' && (i < 2 || /[\s:,="'(\[]/.test(content[i - 2]));
}

/** Keep one finding per (line, primitive, algorithm family); prefer higher confidence. */
function dedupe(raws) {
  const best = new Map();
  for (const r of raws) {
    const k = `${r.line}|${r.prim}|${family(r.alg)}`;
    const prev = best.get(k);
    const rank = CONF_RANK[r.comment ? 'low' : r.conf] || 0;
    if (!prev || rank > prev.rank) best.set(k, { r, rank });
  }
  return [...best.values()].map((v) => v.r);
}

/**
 * @param {{path: string, content: string}[]} files
 * @param {{repo?: string, commit?: string, maxFileBytes?: number}} [opts]
 */
export function scanFiles(files, opts = {}) {
  const maxBytes = opts.maxFileBytes || DEFAULT_MAX_FILE_BYTES;
  const findings = [];
  const pqSignals = [];
  const skipped = [];
  const truncated = [];
  let scannedFiles = 0;

  for (const input of files || []) {
    if (!input || typeof input.path !== 'string') continue;
    const path = input.path.replace(/\\/g, '/').replace(/^\.\//, '');
    const context = classifyContext(path);

    if (KEYSTORE_EXT.has(extOf(path))) {
      // Binary keystores cannot be parsed from text; flag by path.
      skipped.push({ path, reason: 'keystore' });
      const file = { path, lang: 'keystore', context };
      findings.push(
        makeFinding(
          { ruleId: 'keystore-file', line: 1, snippet: `[binary keystore ${path.split('/').pop()}, contents not read]`, alg: 'unknown (binary keystore)', prim: 'key-material', threat: 'shor-broken', hndl: false, rec: 'keymat', conf: 'low' },
          file,
        ),
      );
      continue;
    }

    if (CERT_BINARY_EXT.has(extOf(path)) && !(typeof input.content === 'string' && input.content.includes('-----BEGIN '))) {
      // Binary DER certificates hold a public key, not a secret: inventory them as certificates.
      skipped.push({ path, reason: 'binary-certificate' });
      const file = { path, lang: 'certificate', context };
      findings.push(
        makeFinding(
          { ruleId: 'certificate-file', line: 1, snippet: `[binary certificate ${path.split('/').pop()}, contents not read]`, alg: 'unknown (binary certificate)', prim: 'certificate', threat: 'shor-broken', hndl: false, rec: 'cert', conf: 'low' },
          file,
        ),
      );
      continue;
    }

    const reason = skipReason(path, input.content, maxBytes);
    if (reason) {
      skipped.push({ path, reason });
      continue;
    }
    scannedFiles++;
    const file = { path, content: input.content, lang: detectLanguage(path), context };
    const { raw, pq, truncated: cut } = scanOne(file);
    truncated.push(...cut);
    for (const r of dedupe(raw)) findings.push(makeFinding(r, file));
    const seen = new Set();
    for (const s of pq) {
      const k = `${s.line}|${s.algorithm}`;
      if (seen.has(k)) continue;
      seen.add(k);
      pqSignals.push({ ...s, path, context, language: file.lang });
    }
  }

  findings.sort((a, b) => a.path.localeCompare(b.path) || a.line - b.line || a.ruleId.localeCompare(b.ruleId));
  const summary = summarize(findings, pqSignals);
  return {
    findings,
    summary,
    scannedFiles,
    skippedFiles: skipped.length,
    // Additive fields (see SPEC.md Contract notes)
    pqSignals,
    skipped,
    meta: { repo: opts.repo || null, commit: opts.commit || null, rulesVersion: RULES_VERSION, truncated },
  };
}

export const RULES_VERSION = '2026.12.21';
