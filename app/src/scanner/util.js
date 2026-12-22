// Small helpers shared by the scanner modules. Pure JS, no Forge imports.
import { createHash } from 'node:crypto';

/** sha256 hex, truncated. Used for stable ids (not for security). */
export function stableHash(input, len = 16) {
  return createHash('sha256').update(input).digest('hex').slice(0, len);
}

/**
 * Line index for a file: maps a character offset to a 1-based line number.
 * Built lazily so files without matches pay nothing.
 */
export class LineIndex {
  constructor(text) {
    this.text = text;
    this.starts = null;
  }
  build() {
    const starts = [0];
    const t = this.text;
    for (let i = 0; i < t.length; i++) if (t.charCodeAt(i) === 10) starts.push(i + 1);
    this.starts = starts;
  }
  lineOf(offset) {
    if (!this.starts) this.build();
    const s = this.starts;
    let lo = 0;
    let hi = s.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (s[mid] <= offset) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  }
  lineText(line) {
    if (!this.starts) this.build();
    const start = this.starts[line - 1] ?? 0;
    const end = line < this.starts.length ? this.starts[line] - 1 : this.text.length;
    return this.text.slice(start, end).replace(/\r$/, '');
  }
  lineStart(line) {
    if (!this.starts) this.build();
    return this.starts[line - 1] ?? 0;
  }
}

const SECRET_ASSIGN = /((?:secret|passw(?:or)?d|passphrase|token|api[_-]?key|private[_-]?key|client[_-]?secret)["']?\s*[:=]\s*)(["']?)[^\s"',;)]{4,}\2/gi;
const LONG_B64 = /[A-Za-z0-9+/]{40,}={0,2}/g;

// A key split over short string literals: hide the pieces between BEGIN and END (or end of line).
const PEM_TAIL = /-----BEGIN [A-Z0-9 .]+-----.*?(?:-----END |$)/g;
const KEY_PIECE = /(["'`])[A-Za-z0-9+/=]{8,}(?=(?:\\[nr])*["'`])/g;

/** Remove anything that could be key material or a credential from a snippet. */
export function redact(s) {
  return s
    .replace(SECRET_ASSIGN, (_m, pre, q) => `${pre}${q}[redacted]${q}`)
    .replace(LONG_B64, (m) => (/^[A-Za-z]+$/.test(m) ? m : '[redacted]'))
    .replace(PEM_TAIL, (m) => m.replace(KEY_PIECE, '$1[redacted]'));
}

/** Trim a line to at most `max` chars, keeping the region around `col` visible. */
export function makeSnippet(line, col = 0, max = 200) {
  let s = redact(line.trim());
  if (s.length <= max) return s;
  const lead = line.length - line.trimStart().length;
  const c = Math.max(0, col - lead);
  let start = Math.max(0, Math.min(c - 60, s.length - max + 2));
  const out = (start > 0 ? '…' : '') + s.slice(start, start + max - 2) + '…';
  return out.slice(0, max);
}

/** True when the line (as written) is a comment in the common syntaxes. */
export function isCommentLine(line, language) {
  const t = line.trimStart();
  if (t.startsWith('//') || t.startsWith('/*') || t.startsWith('* ') || t === '*' || t.startsWith('<!--')) return true;
  if (t.startsWith('#') && !t.startsWith('#include') && !t.startsWith('#define') && !t.startsWith('#if')) {
    // '#' is a comment in py, rb, shell, yaml, toml, nginx, apache, openssl cnf, terraform.
    return language !== 'cs' && language !== 'c';
  }
  if (t.startsWith('--') && (language === 'sql' || language === 'lua')) return true;
  if (t.startsWith(';') && language === 'config') return true;
  return false;
}

const C_BLOCK_LANGS = new Set(['js', 'ts', 'java', 'kotlin', 'go', 'cs', 'c', 'swift', 'rust', 'php', 'terraform']);

/**
 * Character ranges [start, end) that sit inside block comments: C-style comments in C-like
 * languages, triple-quoted strings in Python (docstrings), and HTML-style comments in XML and docs.
 * Quotes are tracked so a glob like 'src/' + '**' + '/*.js' inside a string does not open a comment.
 * @returns {[number, number][]} sorted, non-overlapping
 */
export function blockCommentRanges(text, language) {
  const ranges = [];
  if (C_BLOCK_LANGS.has(language)) {
    if (!text.includes('/*')) return ranges;
    const n = text.length;
    let i = 0;
    while (i < n) {
      const c = text[i];
      if ((c === '/' && text[i + 1] === '/') || (c === '#' && (language === 'php' || language === 'terraform'))) {
        const e = text.indexOf('\n', i);
        i = e === -1 ? n : e;
      } else if (c === '/' && text[i + 1] === '*') {
        const e = text.indexOf('*/', i + 2);
        const end = e === -1 ? n : e + 2;
        ranges.push([i, end]);
        i = end;
      } else if (c === '"' || c === "'" || c === '`') {
        // Skip the string. ' and " also end at a newline, so a Rust lifetime cannot swallow the file.
        let j = i + 1;
        while (j < n && text[j] !== c) {
          if (text[j] === '\\') j++;
          else if (text[j] === '\n' && c !== '`') break;
          j++;
        }
        i = j + 1;
      } else i++;
    }
  } else if (language === 'py') {
    const re = /("""|''')[\s\S]*?(?:\1|$)/g;
    let m;
    while ((m = re.exec(text))) ranges.push([m.index, m.index + m[0].length]);
  } else if (language === 'xml' || language === 'docs' || language === 'config') {
    const re = /<!--[\s\S]*?(?:-->|$)/g;
    let m;
    while ((m = re.exec(text))) ranges.push([m.index, m.index + m[0].length]);
  }
  return ranges;
}

/** True when offset falls inside one of the sorted ranges. */
export function inRanges(ranges, offset) {
  let lo = 0;
  let hi = ranges.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const [a, b] = ranges[mid];
    if (offset < a) hi = mid - 1;
    else if (offset >= b) lo = mid + 1;
    else return true;
  }
  return false;
}

export function slug(s) {
  return String(s).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 60) || 'root';
}

export const SEVERITIES = ['critical', 'high', 'medium', 'low'];
export const PRIMITIVES = ['key-exchange', 'signature', 'encryption', 'hash', 'protocol', 'key-material', 'certificate'];
