// Minimal .tar.gz reader for Bitbucket repository archives. Pure Node (node:zlib), no dependencies.
// Handles ustar names with prefix, GNU long names (type L) and pax `path` records (type x).
// Bitbucket archives wrap everything in one top-level folder (`{ws}-{slug}-{hash}/`); stripRoot removes it.

import { gunzipSync } from 'node:zlib';

const BLOCK = 512;

function str(buf, start, len) {
  const slice = buf.subarray(start, start + len);
  const nul = slice.indexOf(0);
  return slice.subarray(0, nul === -1 ? slice.length : nul).toString('utf8');
}

function octal(buf, start, len) {
  const s = str(buf, start, len).trim();
  return s ? parseInt(s, 8) : 0;
}

function parsePax(body) {
  const out = {};
  let i = 0;
  const text = body.toString('utf8');
  while (i < text.length) {
    const sp = text.indexOf(' ', i);
    if (sp === -1) break;
    const len = parseInt(text.slice(i, sp), 10);
    if (!len) break;
    const rec = text.slice(sp + 1, i + len - 1);
    const eq = rec.indexOf('=');
    if (eq > 0) out[rec.slice(0, eq)] = rec.slice(eq + 1);
    i += len;
  }
  return out;
}

/**
 * Reads a tar.gz buffer and returns regular files as `{ path, data: Buffer }`.
 * @param {Buffer} gz
 * @param {{ stripRoot?: boolean, maxFileBytes?: number, maxTotalBytes?: number,
 *           accept?: (path: string, size: number) => boolean }} [opts]
 * @returns {{ files: {path: string, data: Buffer}[], skipped: {path: string, reason: string}[] }}
 */
export function readTarGz(gz, opts = {}) {
  const maxTotal = opts.maxTotalBytes ?? 200 * 1024 * 1024;
  const tar = gunzipSync(gz, { maxOutputLength: maxTotal });
  return readTar(tar, opts);
}

export function readTar(tar, opts = {}) {
  const { stripRoot = true, maxFileBytes = 512 * 1024, accept } = opts;
  const files = [];
  const skipped = [];
  let off = 0;
  let longName = null;
  let pax = null;
  while (off + BLOCK <= tar.length) {
    const header = tar.subarray(off, off + BLOCK);
    if (header.every((b) => b === 0)) break;
    const size = octal(header, 124, 12);
    const type = String.fromCharCode(header[156] || 48);
    const bodyStart = off + BLOCK;
    const body = tar.subarray(bodyStart, bodyStart + size);
    off = bodyStart + Math.ceil(size / BLOCK) * BLOCK;

    if (type === 'L') { longName = str(body, 0, body.length); continue; }
    if (type === 'x') { pax = parsePax(body); continue; }
    if (type === 'g') continue;

    let name = str(header, 0, 100);
    const magic = str(header, 257, 6);
    if (magic.startsWith('ustar')) {
      const prefix = str(header, 345, 155);
      if (prefix) name = `${prefix}/${name}`;
    }
    if (longName) name = longName;
    if (pax && pax.path) name = pax.path;
    longName = null;
    pax = null;

    if (type !== '0' && type !== '\0' && type !== '7') continue; // dirs, links, devices
    let path = name.replace(/^\.\//, '');
    if (stripRoot) {
      const slash = path.indexOf('/');
      path = slash === -1 ? path : path.slice(slash + 1);
    }
    if (!path) continue;
    if (size > maxFileBytes) { skipped.push({ path, reason: `larger than ${Math.round(maxFileBytes / 1024)} KB` }); continue; }
    if (accept && !accept(path, size)) continue;
    files.push({ path, data: Buffer.from(body) });
  }
  return { files, skipped };
}

/** Builds a tar buffer (ustar) from `{ path, content }`. Used by tests and the smoke script. */
export function writeTar(entries, root = 'repo-root') {
  const blocks = [];
  for (const e of entries) {
    const data = Buffer.isBuffer(e.content) ? e.content : Buffer.from(String(e.content), 'utf8');
    const full = `${root}/${e.path}`;
    if (Buffer.byteLength(full) > 100) {
      const ln = Buffer.from(full + '\0');
      blocks.push(header('././@LongLink', ln.length, 'L'), pad(ln));
    }
    blocks.push(header(full.slice(0, 100), data.length, '0'), pad(data));
  }
  blocks.push(Buffer.alloc(BLOCK * 2));
  return Buffer.concat(blocks);
}

function pad(buf) {
  const rem = buf.length % BLOCK;
  return rem ? Buffer.concat([buf, Buffer.alloc(BLOCK - rem)]) : buf;
}

function header(name, size, type) {
  const h = Buffer.alloc(BLOCK);
  h.write(name, 0, 100, 'utf8');
  h.write('0000644\0', 100);
  h.write('0000000\0', 108);
  h.write('0000000\0', 116);
  h.write(size.toString(8).padStart(11, '0') + '\0', 124);
  h.write('00000000000\0', 136);
  h.write('        ', 148);
  h.write(type, 156);
  h.write('ustar\0', 257);
  h.write('00', 263);
  let sum = 0;
  for (const b of h) sum += b;
  h.write(sum.toString(8).padStart(6, '0') + '\0 ', 148);
  return h;
}
