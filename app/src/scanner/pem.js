// PEM, DER and OpenSSH key identification. Reads only public structure (algorithm OIDs,
// modulus length, curve). Key bodies never leave this module: callers get a label, not bytes.

const OIDS = {
  '1.2.840.113549.1.1.1': { alg: 'RSA', family: 'RSA' },
  '1.2.840.113549.1.1.10': { alg: 'RSA-PSS', family: 'RSA' },
  '1.2.840.10045.2.1': { alg: 'EC', family: 'EC' },
  '1.2.840.10040.4.1': { alg: 'DSA', family: 'DSA' },
  '1.2.840.113549.1.3.1': { alg: 'DH', family: 'DH' },
  '1.2.840.10046.2.1': { alg: 'DH', family: 'DH' },
  '1.3.101.110': { alg: 'X25519', family: 'X25519' },
  '1.3.101.111': { alg: 'X448', family: 'X448' },
  '1.3.101.112': { alg: 'Ed25519', family: 'Ed25519' },
  '1.3.101.113': { alg: 'Ed448', family: 'Ed448' },
  '2.16.840.1.101.3.4.3.17': { alg: 'ML-DSA-44', family: 'PQ', pq: true },
  '2.16.840.1.101.3.4.3.18': { alg: 'ML-DSA-65', family: 'PQ', pq: true },
  '2.16.840.1.101.3.4.3.19': { alg: 'ML-DSA-87', family: 'PQ', pq: true },
  '2.16.840.1.101.3.4.4.1': { alg: 'ML-KEM-512', family: 'PQ', pq: true },
  '2.16.840.1.101.3.4.4.2': { alg: 'ML-KEM-768', family: 'PQ', pq: true },
  '2.16.840.1.101.3.4.4.3': { alg: 'ML-KEM-1024', family: 'PQ', pq: true },
};
for (let i = 20; i <= 31; i++) OIDS[`2.16.840.1.101.3.4.3.${i}`] = { alg: 'SLH-DSA', family: 'PQ', pq: true };

const CURVES = {
  '1.2.840.10045.3.1.7': 'P-256',
  '1.3.132.0.34': 'P-384',
  '1.3.132.0.35': 'P-521',
  '1.3.132.0.10': 'secp256k1',
  '1.2.840.10045.3.1.1': 'P-192',
  '1.3.132.0.33': 'P-224',
  '1.3.36.3.3.2.8.1.1.7': 'brainpoolP256r1',
};

function b64decode(s) {
  try {
    const clean = s
      .replace(/^[A-Za-z-]+:.*$/gm, '') // RFC 1421 headers such as Proc-Type, DEK-Info
      .replace(/\\[nr]/g, '') // escaped newlines inside string literals
      .replace(/[^A-Za-z0-9+/=]/g, '');
    return Buffer.from(clean, 'base64');
  } catch {
    return null;
  }
}

/** Minimal DER TLV reader. Returns {tag, start, len, hdr, end} or null. */
function tlv(buf, off) {
  if (off + 2 > buf.length) return null;
  const tag = buf[off];
  let len = buf[off + 1];
  let hdr = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4 || off + 2 + n > buf.length) return null;
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[off + 2 + i];
    hdr = 2 + n;
  }
  const start = off + hdr;
  const end = start + len;
  if (end > buf.length) return null;
  return { tag, start, len, hdr, end };
}

function children(buf, node) {
  const out = [];
  let off = node.start;
  while (off < node.end) {
    const c = tlv(buf, off);
    if (!c) break;
    out.push(c);
    off = c.end;
  }
  return out;
}

function decodeOid(buf, node) {
  const b = buf.subarray(node.start, node.end);
  if (!b.length) return '';
  const parts = [Math.floor(b[0] / 40), b[0] % 40];
  let v = 0;
  for (let i = 1; i < b.length; i++) {
    v = v * 128 + (b[i] & 0x7f);
    if (!(b[i] & 0x80)) {
      parts.push(v);
      v = 0;
    }
  }
  return parts.join('.');
}

function intBits(buf, node) {
  let s = node.start;
  while (s < node.end && buf[s] === 0) s++;
  if (s >= node.end) return 0;
  let bits = (node.end - s - 1) * 8;
  let top = buf[s];
  while (top) {
    bits++;
    top >>= 1;
  }
  return bits;
}

function roundRsa(bits) {
  const std = [1024, 1536, 2048, 3072, 4096, 7680, 8192, 15360];
  for (const s of std) if (Math.abs(bits - s) <= 8) return s;
  return bits;
}

/** Interpret an AlgorithmIdentifier SEQUENCE plus optional key bytes. */
function describeAlgId(buf, algIdNode, keyNode) {
  const kids = children(buf, algIdNode);
  if (!kids.length || kids[0].tag !== 0x06) return null;
  const oid = decodeOid(buf, kids[0]);
  const info = OIDS[oid];
  if (!info) return { label: `unknown (OID ${oid})`, family: 'unknown', oid };
  let label = info.alg;
  if (info.family === 'EC' && kids[1] && kids[1].tag === 0x06) {
    const curve = CURVES[decodeOid(buf, kids[1])];
    label = curve ? `EC ${curve}` : 'EC';
  }
  if (info.family === 'RSA' && keyNode) {
    const bits = rsaBitsFromKey(buf, keyNode);
    if (bits) label = `${info.alg}-${bits}`;
  }
  return { label, family: info.family, pq: !!info.pq, oid };
}

/** keyNode is a BIT STRING (SPKI) or OCTET STRING (PKCS#8) wrapping an RSA key SEQUENCE. */
function rsaBitsFromKey(buf, keyNode) {
  let off = keyNode.start + (keyNode.tag === 0x03 ? 1 : 0);
  const seq = tlv(buf, off);
  if (!seq || seq.tag !== 0x30) return 0;
  const k = children(buf, seq);
  // RSAPublicKey: n, e. RSAPrivateKey: version, n, e, ...
  const n = k[0] && k[0].tag === 0x02 && k[0].len <= 2 ? k[1] : k[0];
  return n && n.tag === 0x02 ? roundRsa(intBits(buf, n)) : 0;
}

/** Walk the DER tree and return the first SubjectPublicKeyInfo-shaped node. */
function findSpki(buf, node, depth = 0) {
  if (depth > 8 || node.tag !== 0x30) return null;
  const k = children(buf, node);
  if (k.length === 2 && k[0].tag === 0x30 && k[1].tag === 0x03) {
    const ak = children(buf, k[0]);
    if (ak[0] && ak[0].tag === 0x06) {
      const d = describeAlgId(buf, k[0], k[1]);
      if (d && d.family !== 'unknown') return d;
    }
  }
  for (const c of k) {
    if (c.tag === 0x30 || c.tag === 0xa0) {
      const inner = c.tag === 0xa0 ? children(buf, c).find((x) => x.tag === 0x30) : c;
      if (!inner) continue;
      const r = findSpki(buf, inner, depth + 1);
      if (r) return r;
    }
  }
  return null;
}

/** Signature algorithm of an X.509 certificate (outer SEQUENCE, second element). */
function certSigAlg(buf, root) {
  const k = children(buf, root);
  if (k.length < 2 || k[1].tag !== 0x30) return null;
  const a = children(buf, k[1]);
  if (!a[0] || a[0].tag !== 0x06) return null;
  const oid = decodeOid(buf, a[0]);
  const SIG = {
    '1.2.840.113549.1.1.5': 'sha1WithRSA', '1.2.840.113549.1.1.4': 'md5WithRSA',
    '1.2.840.113549.1.1.11': 'sha256WithRSA', '1.2.840.113549.1.1.12': 'sha384WithRSA',
    '1.2.840.113549.1.1.13': 'sha512WithRSA', '1.2.840.113549.1.1.10': 'RSASSA-PSS',
    '1.2.840.10045.4.1': 'ecdsa-with-SHA1', '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256',
    '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384', '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512',
    '1.3.101.112': 'Ed25519', '2.16.840.1.101.3.4.3.17': 'ML-DSA-44',
    '2.16.840.1.101.3.4.3.18': 'ML-DSA-65', '2.16.840.1.101.3.4.3.19': 'ML-DSA-87',
  };
  return SIG[oid] || null;
}

function parseOpenSshPrivate(der) {
  // "openssh-key-v1\0" magic, then string cipher, string kdf, string kdfopts, uint32 n, string pubkey
  const magic = 'openssh-key-v1\0';
  if (der.length < 40 || der.subarray(0, magic.length).toString('latin1') !== magic) return null;
  let off = magic.length;
  const readStr = () => {
    if (off + 4 > der.length) return null;
    const n = der.readUInt32BE(off);
    off += 4;
    if (off + n > der.length) return null;
    const s = der.subarray(off, off + n);
    off += n;
    return s;
  };
  readStr();
  readStr();
  readStr();
  off += 4;
  const pub = readStr();
  if (!pub || pub.length < 8) return null;
  const tl = pub.readUInt32BE(0);
  return pub.subarray(4, 4 + tl).toString('latin1');
}

export function describeSshKeyType(t) {
  if (t === 'ssh-rsa' || t.startsWith('rsa-sha2')) return { label: 'RSA (SSH)', family: 'RSA' };
  if (t === 'ssh-dss') return { label: 'DSA (SSH)', family: 'DSA' };
  if (t.startsWith('ecdsa-sha2-nistp')) return { label: `ECDSA P-${t.slice(-3)}`, family: 'EC' };
  if (t.startsWith('sk-ecdsa')) return { label: 'ECDSA P-256 (security key)', family: 'EC' };
  if (t === 'ssh-ed25519' || t.startsWith('sk-ssh-ed25519')) return { label: 'Ed25519 (SSH)', family: 'Ed25519' };
  return { label: t, family: 'unknown' };
}

/**
 * Identify a PEM block.
 * @param {string} type  text after BEGIN, e.g. "RSA PRIVATE KEY", "CERTIFICATE"
 * @param {string} body  base64 body (never echoed back)
 * @returns {{kind: 'private-key'|'public-key'|'certificate'|'csr'|'params'|'other', label: string, family: string, pq?: boolean, sigAlg?: string|null, encrypted?: boolean}}
 */
export function identifyPem(type, body) {
  const T = type.toUpperCase().trim();
  const der = b64decode(body);
  const root = der && der.length ? tlv(der, 0) : null;
  const legacy = { 'RSA PRIVATE KEY': 'RSA', 'RSA PUBLIC KEY': 'RSA', 'EC PRIVATE KEY': 'EC', 'DSA PRIVATE KEY': 'DSA' };
  const kind = /CERTIFICATE REQUEST/.test(T)
    ? 'csr'
    : /CERTIFICATE/.test(T)
      ? 'certificate'
      : /PRIVATE KEY/.test(T)
        ? 'private-key'
        : /PUBLIC KEY/.test(T)
          ? 'public-key'
          : /PARAMETERS/.test(T)
            ? 'params'
            : 'other';

  if (T === 'OPENSSH PRIVATE KEY') {
    const t = der ? parseOpenSshPrivate(der) : null;
    const d = t ? describeSshKeyType(t) : { label: 'SSH private key', family: 'unknown' };
    return { kind, ...d };
  }
  if (T === 'ENCRYPTED PRIVATE KEY') return { kind, label: 'encrypted private key (algorithm hidden)', family: 'unknown', encrypted: true };
  if (T === 'DH PARAMETERS' || T === 'X9.42 DH PARAMETERS') {
    let label = 'DH';
    if (root && root.tag === 0x30) {
      const k = children(der, root);
      if (k[0] && k[0].tag === 0x02) label = `DH-${roundRsa(intBits(der, k[0]))}`;
    }
    return { kind, label, family: 'DH' };
  }
  if (T === 'EC PARAMETERS') return { kind, label: 'EC', family: 'EC' };

  if (legacy[T]) {
    let label = legacy[T];
    if (root && root.tag === 0x30) {
      const k = children(der, root);
      if (legacy[T] === 'RSA') {
        const n = T === 'RSA PUBLIC KEY' ? k[0] : k[1];
        if (n && n.tag === 0x02) label = `RSA-${roundRsa(intBits(der, n))}`;
      } else if (legacy[T] === 'EC') {
        const params = k.find((x) => x.tag === 0xa0);
        const oidNode = params && children(der, params)[0];
        const curve = oidNode && oidNode.tag === 0x06 ? CURVES[decodeOid(der, oidNode)] : null;
        if (curve) label = `EC ${curve}`;
      }
    }
    if (/PRIVATE/.test(T) && /Proc-Type:\s*4,ENCRYPTED/i.test(body)) return { kind, label, family: legacy[T], encrypted: true };
    return { kind, label, family: legacy[T] };
  }

  if (!root || root.tag !== 0x30) return { kind, label: kind === 'certificate' ? 'certificate (unparsed)' : 'unknown', family: 'unknown' };

  if (T === 'PRIVATE KEY') {
    // PKCS#8: version INTEGER, AlgorithmIdentifier, OCTET STRING privateKey
    const k = children(der, root);
    if (k[1] && k[1].tag === 0x30) {
      const d = describeAlgId(der, k[1], k[2] && k[2].tag === 0x04 ? k[2] : null);
      if (d) return { kind, ...d };
    }
    return { kind, label: 'unknown', family: 'unknown' };
  }

  const spki = findSpki(der, root);
  const out = { kind, label: spki ? spki.label : 'unknown', family: spki ? spki.family : 'unknown', pq: !!(spki && spki.pq) };
  if (kind === 'certificate') out.sigAlg = certSigAlg(der, root);
  return out;
}

/**
 * True when there is key data between the BEGIN and END lines. Code that builds or strips PEM text
 * (`'-----BEGIN PRIVATE KEY-----' + der + '-----END ...'`) and placeholders such as `...` have none.
 * Data is one long base64 run, a body that is nothing but base64 and line breaks, or short string
 * pieces that decode to a DER structure.
 */
export function hasPemBody(body) {
  if (/[A-Za-z0-9+/=]{40}/.test(body)) return true;
  if (/^[A-Za-z0-9+/=\s\\]*$/.test(body)) return body.replace(/\\[nr]|\s/g, '').length >= 24;
  let quoted = 0; // a key split over short string literals
  for (const q of body.matchAll(/["'`]([A-Za-z0-9+/=]{8,})(?:\\[nr])*(?=["'`])/g)) quoted += q[1].length;
  if (quoted >= 48) return true;
  const der = b64decode(body);
  const root = der && tlv(der, 0);
  if (!root || root.tag !== 0x30 || root.len < 32) return false;
  const first = tlv(der, root.start);
  return !!first && (first.tag === 0x02 || first.tag === 0x30);
}

/** Regex for PEM blocks. Group 1 = type, group 2 = body. A body never spans another BEGIN line. */
export const PEM_RE = /-----BEGIN ([A-Z0-9 .]+)-----((?:[^-]|-(?!----BEGIN ))*?)-----END \1-----/g;
