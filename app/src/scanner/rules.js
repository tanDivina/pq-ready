// Detection rules. Each rule is a code-shaped regex (never a bare word), scoped to languages,
// with a cheap lowercase `hints` prefilter so files that cannot match are skipped in O(n).
//
// A rule either yields a fixed result or an `emit(m, ctx)` function that returns one or more
// result overrides ({alg, prim, threat, hndl, conf, rec, ruleId, effort}) or null to drop the match.

const JS = ['js', 'ts'];
const PY = ['py'];
const JVM = ['java', 'kotlin'];
const GO = ['go'];
const CS = ['cs'];
const RB = ['rb'];
const PHP = ['php'];
const RUST = ['rust'];
const C = ['c'];
const SWIFT = ['swift'];
const SHELL = ['shell'];
const CODE = [...JS, ...PY, ...JVM, ...GO, ...CS, ...RB, ...PHP, ...RUST, ...C, ...SWIFT, ...SHELL];
const CONF = ['config', 'yaml', 'toml', 'json', 'xml', 'terraform'];
const KEYTEXT = ['pem', 'config', 'yaml', 'json', 'terraform', 'shell', 'text', 'toml', 'xml', 'docs', ...CODE];

// ---------- helpers ----------

export function normCurve(c) {
  if (!c) return null;
  const s = String(c).toLowerCase().replace(/[^a-z0-9]/g, '');
  if (/^(p256|prime256v1|secp256r1|nistp256|nistp256r1|x962prime256v1)$/.test(s)) return 'P-256';
  if (/^(p384|secp384r1|nistp384)$/.test(s)) return 'P-384';
  if (/^(p521|secp521r1|nistp521)$/.test(s)) return 'P-521';
  if (/^(p224|secp224r1|nistp224)$/.test(s)) return 'P-224';
  if (/^(p192|prime192v1|secp192r1)$/.test(s)) return 'P-192';
  if (s === 'secp256k1' || s === 'k256') return 'secp256k1';
  if (s === 'x25519' || s === 'curve25519') return 'X25519';
  if (s === 'x448' || s === 'curve448') return 'X448';
  if (s.startsWith('brainpool')) return c;
  return String(c);
}

function num(re, text) {
  const m = re.exec(text);
  return m ? Number(m[1]) : null;
}

// Usage hints decide whether an RSA/EC key is used for encryption/key exchange (HNDL) or for
// signatures. Algorithm-specific hints (OAEP, publicEncrypt, Cipher "RSA/...", ECDH, KeyAgreement)
// count anywhere in the file. Weaker, call-shaped hints only count in a window around the key.
// Generic symmetric calls (Fernet(k).encrypt, PBKDF2 deriveKey/deriveBits) never count.
const ENC_HINT = /OAEP|publicEncrypt|privateDecrypt|Encrypt(?:PKCS1v15|OAEP)|PKCS1_OAEP|RSAEncryptionPadding|Cipher\.getInstance\(\s*"RSA|openssl_public_encrypt|RSA_public_encrypt|Pkcs1v15Encrypt/;
const ENC_HINT_NEAR = /\bpublic_encrypt\b|\bprivate_decrypt\b|\.encrypt\([^\n)]*PKCS1v15|\b\w*(?:rsa|pub(?:lic)?_?key)\w*\.encrypt\(/i;
const KEX_HINT = /ECDH(?!E)|KeyAgreement|diffieHellman|createECDH|ECDiffieHellman|ecdh\./;
const KEX_HINT_NEAR = /\.exchange\(/;
export const USAGE_WINDOW = 600;

function usage(ctx, strong, near) {
  if (typeof ctx === 'string') return strong.test(ctx) || near.test(ctx);
  return strong.test(ctx.text) || near.test(ctx.around(USAGE_WINDOW));
}
function rsaUsage(ctx) {
  return usage(ctx, ENC_HINT, ENC_HINT_NEAR) ? { prim: 'encryption', hndl: true, rec: 'pke' } : { prim: 'signature', hndl: false, rec: 'sig' };
}
function ecUsage(ctx) {
  return usage(ctx, KEX_HINT, KEX_HINT_NEAR) ? { prim: 'key-exchange', hndl: true, rec: 'kex', kind: 'ECDH' } : { prim: 'signature', hndl: false, rec: 'sig', kind: 'ECDSA' };
}
const rsaLabel = (bits) => (bits ? `RSA-${bits}` : 'RSA');

/** Classify a symmetric cipher name (OpenSSL, Java, Node, PHP styles). */
export function classifyCipher(name) {
  const n = String(name).toLowerCase();
  if (/^(des-?ede|des3|desede|3des|tripledes|des-ede3|des_ede)/.test(n)) return { alg: '3DES', threat: 'classically-weak', rec: 'cipher' };
  if (/^des(\b|[-_/]|$)|^des-cbc|^des-ecb/.test(n)) return { alg: 'DES', threat: 'classically-weak', rec: 'cipher' };
  if (/^(rc4|arc4|arcfour)/.test(n)) return { alg: 'RC4', threat: 'classically-weak', rec: 'cipher' };
  if (/^rc2/.test(n)) return { alg: 'RC2', threat: 'classically-weak', rec: 'cipher' };
  if (/^(bf|blowfish)([-_/]|$)/.test(n)) return { alg: 'Blowfish', threat: 'classically-weak', rec: 'cipher' };
  if (/^aes/.test(n) && /ecb/.test(n)) return { alg: 'AES-ECB', threat: 'classically-weak', rec: 'ecb' };
  if (/^aes[-_]?128/.test(n) || /^id-aes128/.test(n)) return { alg: 'AES-128', threat: 'grover-weakened', rec: 'aes128' };
  return null;
}

// Static RSA key transport. Only full suite names count: OpenSSL aliases such as AESGCM, AES256
// or CAMELLIA also expand to ECDHE suites, so they say nothing about RSA key transport.
const STATIC_RSA_SUITE = /^(?:TLS_RSA_WITH_\w+|AES(?:128|256)(?:-GCM)?-SHA(?:256|384)?|AES(?:128|256)-CCM8?|DES-CBC3-SHA|CAMELLIA(?:128|256)-SHA(?:256)?|SEED-SHA|IDEA-CBC-SHA|RC4-(?:SHA|MD5)|kRSA|RSA)$/i;
const WEAK_SUITE = /(^|[-_])(RC4|DES|3DES|DES-CBC3|MD5|NULL|EXPORT|EXP|aNULL|eNULL|ADH|AECDH)([-_]|$)/i;

/** Analyze an OpenSSL / IANA cipher list. Returns zero or more results. */
export function analyzeCipherList(list) {
  const toks = String(list)
    .split(/[:,\s]+/)
    .map((t) => t.trim().replace(/^["']|["']$/g, ''))
    .filter(Boolean);
  const enabled = toks.filter((t) => !/^[!-]/.test(t)).map((t) => t.replace(/^\+/, ''));
  const out = [];
  const weak = enabled.filter((t) => WEAK_SUITE.test(t) && !/^(HIGH|MEDIUM|DEFAULT|ALL)$/i.test(t));
  if (weak.length)
    out.push({ ruleId: 'tls-weak-cipher', alg: weak.slice(0, 3).join(', ').slice(0, 60), prim: 'protocol', threat: 'classically-weak', hndl: false, rec: 'cipher' });
  const stat = enabled.filter((t) => STATIC_RSA_SUITE.test(t) && !weak.includes(t));
  if (stat.length)
    out.push({ ruleId: 'tls-static-rsa-kex', alg: 'RSA key transport', prim: 'key-exchange', threat: 'shor-broken', hndl: true, rec: 'tls-static-rsa' });
  return out;
}

/** Analyze a protocol list such as "TLSv1 TLSv1.1 TLSv1.2" or Apache "all -SSLv3". */
export function legacyProtocols(list) {
  const toks = String(list).split(/[\s,:;"'[\]]+/).filter(Boolean);
  const enabled = new Set();
  for (const raw of toks) {
    const off = raw.startsWith('-') || raw.startsWith('!');
    const t = raw.replace(/^[-+!]/, '').replace(/^TLSv1\.0$/i, 'TLSv1').replace(/^TLS1_0$/i, 'TLSv1').replace(/^TLS1_1$/i, 'TLSv1.1');
    const set = /^all$/i.test(t) ? ['SSLv3', 'TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3'] : [t];
    for (const s of set) off ? enabled.delete(s) : enabled.add(s);
  }
  return ['SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.1'].filter((p) => [...enabled].some((e) => e.toLowerCase() === p.toLowerCase()));
}

const PQ_GROUP = /mlkem|kyber|sntrup/i;

/** Tokens of a group / algorithm list that stay enabled ('-x' and '!x' remove x). */
export function enabledTokens(list) {
  return String(list).split(/[:,\s]+/).filter(Boolean).filter((t) => !/^[-!]/.test(t)).map((t) => t.replace(/^[+?*^]+/, ''));
}

function curveListResult(list, ruleId = 'tls-classical-kex') {
  const toks = enabledTokens(list);
  if (toks.some((t) => PQ_GROUP.test(t))) return null; // reported as a PQ signal instead
  const groups = toks.slice(0, 3).join(', ');
  return { ruleId, alg: `ECDH (${groups || 'classical groups'})`.slice(0, 60), prim: 'key-exchange', threat: 'shor-broken', hndl: true, rec: 'tls' };
}

function jwtAlg(a) {
  const A = a.toUpperCase();
  if (A === 'EDDSA') return 'Ed25519 (JWT EdDSA)';
  if (A === 'ES256K') return 'ECDSA secp256k1 (JWT ES256K)';
  if (A.startsWith('ES')) return `ECDSA P-${A === 'ES512' ? '521' : A.slice(2)} (JWT ${A})`;
  return `RSA (JWT ${A})`;
}
const JWT_ALGS = '(?:RS|PS|ES)(?:256|384|512)|ES256K|EdDSA';

// Context helpers for the Go, Java, Ruby and PHP rules below. All look at a bounded slice.

/** Text on the match's own line, before the match (at most 160 characters). */
function beforeOnLine(ctx, i) {
  return ctx.text.slice(Math.max(0, i - 160, ctx.text.lastIndexOf('\n', i - 1) + 1), i);
}

/** Head of the statement that opens the innermost bracket around offset i, e.g. 'CipherSuites: []uint16'. */
function enclosingHead(text, i) {
  let depth = 0;
  for (let p = i - 1; p >= 0 && i - p < 2000; p--) {
    const c = text[p];
    if (c === ')' || c === '}' || c === ']') depth++;
    else if (c === '(' || c === '{' || c === '[') {
      if (depth === 0) return text.slice(Math.max(0, p - 120), p).split(/[;{}]/).pop();
      depth--;
    }
  }
  return '';
}

/** True when a name is only compared or looked up ('case X:', '.equals(X)', 'X ->'), not used. */
function isNameCheck(ctx, m) {
  const pre = beforeOnLine(ctx, m.index);
  const post = ctx.text.slice(m.index + m[0].length, m.index + m[0].length + 40);
  return /^\s*case\b/.test(pre) || /(?:\.(?:equals|equalsIgnoreCase|startsWith|endsWith|contains|containsKey)\s*\(|[=!]=)\s*$/.test(pre)
    || /^\s*(?:\.\s*equals|->|[=!]=)/.test(post);
}

// setExcludeCipherSuites(...), disabledCiphers = ..., CIPHER_DENYLIST = ...
const EXCLUSION_LIST = /(?:exclude|disabled?|black(?:list(?:ed)?)?|den(?:y|ied)|blocked|forbidden|unsupported|insecure|weak|bad)_?(?:tls_?|ssl_?)?(?:cipher|suite)|(?:cipher|suite)s?_?\w{0,10}_?(?:black|deny|block|exclu)/i;

/** Static RSA suite names in Go and Java: skip definitions, lookup tables, comparisons and exclusion lists. */
function configuresSuite(m, ctx) {
  if (isNameCheck(ctx, m)) return false;
  const pre = beforeOnLine(ctx, m.index);
  const post = ctx.text.slice(m.index + m[0].length, m.index + m[0].length + 40);
  if (/^\s*:(?!:)/.test(post) || /"\s*:\s*$/.test(pre)) return false; // name to id table
  if (/^\s*(?:uint16\s*)?=(?!=)|^\s*\(/.test(post) || /\b0x[0-9a-f]{2,4}\b/i.test(ctx.lineText)) return false; // definition with its IANA id
  const head = `${enclosingHead(ctx.text, m.index)} ${pre}`;
  if (EXCLUSION_LIST.test(head)) return false;
  if (m[0][0] === '"') return ctx.lang !== 'go' || /cipher/i.test(head); // Go code rarely sets suites by name
  return m[0].includes('.') || /\bCipherSuites\s*[:=]/.test(head); // unqualified: only inside a CipherSuites list
}

// ---------- rule table ----------

/** @type {any[]} */
export const RULES = [];
function rule(def) {
  const flags = def.re.flags.includes('g') ? def.re.flags : def.re.flags + 'g';
  RULES.push({ conf: 'high', hndl: false, fallback: false, ...def, re: new RegExp(def.re.source, flags) });
}

// ===== JavaScript / TypeScript (Node crypto, WebCrypto, libraries) =====
rule({
  id: 'node-keygen', langs: JS, hints: ['generatekeypair'],
  re: /\bgenerateKeyPair(?:Sync)?\s*\(\s*['"`](rsa|rsa-pss|ec|dsa|dh|ed25519|ed448|x25519|x448)['"`]/,
  emit(m, ctx) {
    const t = m[1].toLowerCase();
    const win = ctx.after(400);
    if (t === 'rsa' || t === 'rsa-pss') {
      const bits = num(/modulusLength\s*:\s*(\d{3,5})/, win);
      const u = t === 'rsa-pss' ? { prim: 'signature', hndl: false, rec: 'sig' } : rsaUsage(ctx);
      return { ruleId: 'rsa-keygen', alg: rsaLabel(bits), ...u };
    }
    if (t === 'ec') {
      const curve = normCurve((/namedCurve\s*:\s*['"`]([\w-]+)['"`]/.exec(win) || [])[1]);
      const u = ecUsage(ctx);
      return { ruleId: u.kind === 'ECDH' ? 'ecdh-keygen' : 'ecdsa-keygen', alg: `${u.kind}${curve ? ' ' + curve : ''}`, prim: u.prim, hndl: u.hndl, rec: u.rec };
    }
    if (t === 'dsa') return { ruleId: 'dsa-keygen', alg: 'DSA', prim: 'signature', rec: 'sig' };
    if (t === 'dh') return { ruleId: 'dh-keygen', alg: 'DH', prim: 'key-exchange', hndl: true, rec: 'kex' };
    if (t === 'x25519' || t === 'x448') return { ruleId: 'ecdh-keygen', alg: t === 'x25519' ? 'X25519' : 'X448', prim: 'key-exchange', hndl: true, rec: 'kex' };
    return { ruleId: 'eddsa-keygen', alg: t === 'ed25519' ? 'Ed25519' : 'Ed448', prim: 'signature', rec: 'sig' };
  },
  threat: 'shor-broken',
});
rule({
  id: 'node-ecdh', langs: JS, hints: ['createecdh'], re: /\bcreateECDH\s*\(\s*['"`]([\w-]+)['"`]/,
  emit: (m) => ({ ruleId: 'ecdh-keyexchange', alg: `ECDH ${normCurve(m[1])}` }),
  prim: 'key-exchange', threat: 'shor-broken', hndl: true, rec: 'kex',
});
rule({
  id: 'dh-keyexchange', langs: JS, hints: ['diffiehellman'], re: /\b(?:createDiffieHellman(?:Group)?|getDiffieHellman)\s*\(\s*(?:['"`](\w+)['"`]|(\d{3,5}))?/,
  emit: (m) => ({ alg: m[1] ? `DH (${m[1]})` : m[2] ? `DH-${m[2]}` : 'DH' }),
  prim: 'key-exchange', threat: 'shor-broken', hndl: true, rec: 'kex',
});
rule({
  id: 'rsa-encrypt', langs: JS, hints: ['publicencrypt', 'privatedecrypt'], re: /\b(?:crypto\.)?(?:publicEncrypt|privateDecrypt)\s*\(/,
  alg: 'RSA', prim: 'encryption', threat: 'shor-broken', hndl: true, rec: 'pke',
});
rule({
  id: 'node-sign', langs: JS, hints: ['createsign', 'createverify'], re: /\bcreate(?:Sign|Verify)\s*\(\s*['"`]([\w-]+)['"`]/,
  emit(m) {
    const a = m[1].toLowerCase();
    if (a.includes('rsa')) return { ruleId: 'rsa-sign', alg: 'RSA' };
    if (a.includes('ecdsa')) return { ruleId: 'ecdsa-sign', alg: 'ECDSA' };
    if (a.includes('dsa')) return { ruleId: 'dsa-sign', alg: 'DSA' };
    return { ruleId: 'rsa-sign', alg: 'RSA or ECDSA (key-dependent)', conf: 'medium' };
  },
  prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
rule({
  id: 'webcrypto', langs: JS, hints: ['rsa-oaep', 'rsassa', 'rsa-pss', 'ecdsa', 'ecdh', 'ed25519', 'x25519'],
  guard: (t) => /\bsubtle\b|webcrypto|crypto\.subtle|SubtleCrypto/.test(t),
  re: /['"`](RSA-OAEP|RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|ECDH|Ed25519|X25519)['"`]/,
  emit(m, ctx) {
    const win = ctx.after(250);
    const curve = normCurve((/namedCurve\s*:\s*['"`]([\w-]+)['"`]/.exec(win) || [])[1]);
    const bits = num(/modulusLength\s*:\s*(\d{3,5})/, win);
    switch (m[1]) {
      case 'RSA-OAEP': return { ruleId: 'rsa-encrypt', alg: rsaLabel(bits), prim: 'encryption', hndl: true, rec: 'pke' };
      case 'ECDH': return { ruleId: 'ecdh-keyexchange', alg: `ECDH${curve ? ' ' + curve : ''}`, prim: 'key-exchange', hndl: true, rec: 'kex' };
      case 'X25519': return { ruleId: 'ecdh-keyexchange', alg: 'X25519', prim: 'key-exchange', hndl: true, rec: 'kex' };
      case 'ECDSA': return { ruleId: 'ecdsa-sign', alg: `ECDSA${curve ? ' ' + curve : ''}`, prim: 'signature', rec: 'sig' };
      case 'Ed25519': return { ruleId: 'eddsa-sign', alg: 'Ed25519', prim: 'signature', rec: 'sig' };
      default: return { ruleId: 'rsa-sign', alg: rsaLabel(bits), prim: 'signature', rec: 'sig' };
    }
  },
  threat: 'shor-broken',
});
rule({
  id: 'jwt-asymmetric', langs: [...JS, ...PY, ...RB, ...PHP], hints: ['rs256', 'rs384', 'rs512', 'ps256', 'ps384', 'ps512', 'es256', 'es384', 'es512', 'eddsa'],
  re: new RegExp(`\\b(?:algorithms?|alg)['"]?\\s*[:=]\\s*\\[?\\s*['"\`](${JWT_ALGS})['"\`]`),
  emit: (m) => ({ alg: jwtAlg(m[1]) }),
  prim: 'signature', threat: 'shor-broken', rec: 'jwt', effort: 'S',
});
rule({
  id: 'jwt-asymmetric', langs: [...JS, ...RB, ...PHP], hints: ['importpkcs8', 'importspki', 'importx509', 'importjwk', 'jwt'],
  re: new RegExp(`\\b(?:import(?:PKCS8|SPKI|X509|JWK)|JWT(?:::|\\.)(?:encode|decode))\\s*\\([^)\\n]*?['"\`](${JWT_ALGS})['"\`]`),
  emit: (m) => ({ alg: jwtAlg(m[1]) }),
  prim: 'signature', threat: 'shor-broken', rec: 'jwt',
});
// Enum-style algorithm names in JS/TS JWT libraries, e.g. atlassian-jwt `jwt.AsymmetricAlgorithm.RS256`
// (found missing on atlassian/atlassian-connect-express, Dec 2026).
rule({
  id: 'jwt-asymmetric', langs: JS, hints: ['algorithm.'],
  re: new RegExp(`\\b(?:Asymmetric)?Algorithms?\\.(${JWT_ALGS})\\b`),
  emit: (m) => ({ alg: jwtAlg(m[1]) }),
  prim: 'signature', threat: 'shor-broken', rec: 'jwt',
});
rule({
  id: 'jwt-asymmetric', langs: ['json'], hints: ['"alg"'],
  re: new RegExp(`"alg"\\s*:\\s*"(${JWT_ALGS})"`),
  emit: (m) => ({ alg: jwtAlg(m[1]) }),
  prim: 'signature', threat: 'shor-broken', rec: 'jwt',
});
rule({
  id: 'jwt-asymmetric', langs: [...JVM, ...GO, ...CS], hints: ['signingmethod', 'signaturealgorithm', 'jwsalgorithm', 'algorithm.', 'securityalgorithms'],
  re: /\b(?:SigningMethod(RS|PS|ES)(256|384|512)|(?:SignatureAlgorithm|JWSAlgorithm)\.(RS|PS|ES)(256|384|512)|Algorithm\.(RSA|ECDSA)(256|384|512)|SecurityAlgorithms\.(RsaSha|RsaSsaPssSha|EcdsaSha)(256|384|512)|SigningMethodEdDSA)\b/,
  emit(m) {
    if (m[0] === 'SigningMethodEdDSA') return { alg: 'Ed25519 (JWT EdDSA)' };
    const fam = m[1] || m[3] || m[5] || m[7];
    const size = m[2] || m[4] || m[6] || m[8];
    const isEc = /^(ES|ECDSA|EcdsaSha)$/.test(fam);
    const isPs = /^(PS|RsaSsaPssSha)$/.test(fam);
    return { alg: jwtAlg(`${isEc ? 'ES' : isPs ? 'PS' : 'RS'}${size}`) };
  },
  prim: 'signature', threat: 'shor-broken', rec: 'jwt',
});
rule({
  id: 'rsa-keygen', langs: JS, hints: ['nodersa', 'pki.rsa', 'jsencrypt'],
  re: /\bnew\s+(?:NodeRSA|JSEncrypt)\s*\(|\bpki\.rsa\.generateKeyPair\s*\(/,
  emit: (m, ctx) => ({ alg: rsaLabel(num(/(?:\bb\s*:\s*|bits\s*:\s*|generateKeyPair\s*\(\s*|NodeRSA\s*\(\s*\{\s*b\s*:\s*)(\d{3,5})/, ctx.after(200))), ...rsaUsage(ctx) }),
  prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
rule({
  id: 'ecdsa-keygen', langs: JS, hints: ['elliptic'], re: /\bnew\s+(?:EC|elliptic\.ec|EdDSA)\s*\(\s*['"`]([\w-]+)['"`]/,
  guard: (t) => /elliptic/.test(t),
  emit(m, ctx) {
    const c = normCurve(m[1]);
    if (/ed25519/i.test(m[1])) return { ruleId: 'eddsa-keygen', alg: 'Ed25519' };
    const u = ecUsage(ctx);
    return { ruleId: u.kind === 'ECDH' ? 'ecdh-keygen' : 'ecdsa-keygen', alg: `${u.kind} ${c}`, prim: u.prim, hndl: u.hndl, rec: u.rec };
  },
  prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
rule({
  id: 'nacl-classical', langs: JS, hints: ['nacl.'], re: /\bnacl\.(box|sign|scalarMult)\b/,
  emit: (m) => (m[1] === 'sign' ? { ruleId: 'eddsa-sign', alg: 'Ed25519', prim: 'signature', hndl: false, rec: 'sig' } : { ruleId: 'ecdh-keyexchange', alg: 'X25519', prim: 'key-exchange', hndl: true, rec: 'kex' }),
  threat: 'shor-broken', fallback: true,
});
rule({
  id: 'noble-curves', langs: JS, hints: ['@noble/curves'], re: /['"]@noble\/curves\/(secp256k1|p256|p384|p521|nist|ed25519|ed448)(?:\.js)?['"]/,
  emit(m) {
    const k = m[1];
    if (k === 'ed25519' || k === 'ed448') return { ruleId: 'eddsa-sign', alg: k === 'ed25519' ? 'Ed25519 or X25519' : 'Ed448 or X448', prim: 'signature', rec: 'sig' };
    return { ruleId: 'ecdsa-sign', alg: `ECDSA ${k === 'nist' ? 'NIST curves' : normCurve(k)}`, prim: 'signature', rec: 'sig' };
  },
  threat: 'shor-broken', conf: 'medium', fallback: true,
});
rule({
  id: 'tls-legacy-protocol', langs: [...JS, ...CONF], hints: ['minversion', 'secureprotocol', 'maxversion'],
  re: /\b(?:minVersion|secureProtocol)\s*:\s*['"`](SSLv3|TLSv1(?:\.1)?|SSLv3_method|TLSv1_method|TLSv1_1_method|SSLv23_method)['"`]/,
  emit: (m) => ({ alg: m[1].replace(/_method$/, '').replace('SSLv23', 'SSLv3+').replace(/_1$/, '.1') }),
  prim: 'protocol', threat: 'classically-weak', rec: 'tls-legacy',
});
rule({
  id: 'tls-classical-kex', langs: [...JS, ...PY], hints: ['ecdhcurve', 'set_ecdh_curve'],
  re: /\b(?:ecdhCurve\s*:\s*|set_ecdh_curve\s*\(\s*)['"`]([^'"`]+)['"`]/,
  emit: (m) => (m[1] === 'auto' ? { ...curveListResult('library default'), conf: 'low' } : curveListResult(m[1])),
  prim: 'key-exchange', threat: 'shor-broken', hndl: true, rec: 'tls',
});
rule({
  id: 'tls-cipher-list', langs: [...JS, ...PY, ...CONF], hints: ['ciphers', 'ciphersuite', 'cipherstring'],
  re: /\b(?:ssl_ciphers|SSLCipherSuite|ssl-ciphers|CipherString|ciphers|set_ciphers\s*\()\s*[:=(\s]\s*['"`]?([A-Za-z0-9!+:_\- ,.@=]{3,})['"`;]?/,
  emit: (m) => analyzeCipherList(m[1]),
  prim: 'protocol', threat: 'classically-weak', rec: 'cipher',
});

// ===== Node / generic hashing and ciphers =====
rule({
  id: 'weak-hash', langs: JS, hints: ['createhash'], re: /\bcreateHash\s*\(\s*['"`](md5|md4|sha1|sha-1|ripemd160)['"`]/i,
  emit: (m) => ({ alg: m[1].toLowerCase().startsWith('sha') ? 'SHA-1' : m[1].toUpperCase() }),
  prim: 'hash', threat: 'classically-weak', rec: 'hash',
});
rule({
  id: 'symmetric-cipher', langs: [...JS, ...RB, ...PHP], hints: ['createcipher', 'createdecipher', 'openssl::cipher', 'openssl_encrypt', 'openssl_decrypt'],
  re: /\b(?:create(?:De)?cipher(?:iv)?\s*\(\s*|OpenSSL::Cipher\.new\s*\(\s*|openssl_(?:en|de)crypt\s*\([^,\n]+,\s*)['"`]([\w-]+)['"`]/i,
  emit(m) {
    const c = classifyCipher(m[1]);
    return c ? { alg: c.alg, threat: c.threat, rec: c.rec, ruleId: c.rec === 'ecb' ? 'ecb-mode' : c.rec === 'aes128' ? 'aes-128' : 'weak-cipher' } : null;
  },
  prim: 'encryption', threat: 'classically-weak', rec: 'cipher',
});

// ----- Shared by the JS and Python list rules -----

/** The call that starts at offset i, up to its closing parenthesis (at most 300 characters). */
function callText(text, i) {
  let depth = 0;
  for (let j = i; j < Math.min(text.length, i + 300); j++) {
    if (text[j] === '(') depth++;
    else if (text[j] === ')' && --depth <= 0) return text.slice(i, j + 1);
    else if (text[j] === '\n' && depth === 0) return text.slice(i, j);
  }
  return text.slice(i, i + 300);
}

// True when `between` (the text from an earlier algorithm name to this one) stays inside one list,
// table, enum or run of `case` labels. Used to report a list once per algorithm type, not per entry.
function sameList(between) {
  if (/^['"`]\s*:\s*case\s+$/.test(between) || /^['"`],?\s*\n\s*\w+\s*=\s*$/.test(between)) return true;
  let depth = 0;
  let comma = false;
  for (const c of between) {
    if (c === ';') return false;
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') {
      if (--depth < 0) return false;
    } else if (c === ',' && depth === 0) comma = true;
  }
  return comma;
}
const LIST_LOOKBACK = 600;
/** Is there an earlier quoted name matching `source` in the same list literal as offset i? */
function listedBefore(text, i, source) {
  const win = text.slice(Math.max(0, i - LIST_LOOKBACK), i);
  let end = -1;
  for (const p of win.matchAll(new RegExp(`['"\`](?:${source})(?=['"\`])`, 'g'))) {
    // An entry that is commented out does not stand in for a live one.
    if (!/(?:^|\n)[ \t]*(?:\/\/|#|\*)[^\n]*$/.test(win.slice(Math.max(0, p.index - 200), p.index))) end = p.index + p[0].length;
  }
  return end >= 0 && sameList(win.slice(end));
}
/** A `case 'x':` or `=== 'x'` branch on a name of a type the file already mentioned further up. */
function repeatedBranch(text, i, source) {
  if (!/(?:\bcase\s+|[=!]==?\s*|\b(?:indexOf|includes)\s*\(\s*)b?$/.test(text.slice(Math.max(0, i - 40), i))) return false;
  const first = text.search(new RegExp(`['"\`](?:${source})['"\`]`));
  return first >= 0 && first < i;
}
/** Text of the innermost [...] or (...) around offset i ('' when none is close). */
function enclosingList(text, i) {
  let depth = 0;
  for (let a = i - 1; a >= Math.max(0, i - 1500); a--) {
    const c = text[a];
    if (c === ')' || c === ']') depth++;
    else if ((c === '(' || c === '[') && --depth < 0) {
      const close = text.slice(i, i + 1500).search(/[)\]]/);
      return text.slice(a, close < 0 ? i + 1500 : i + close);
    }
  }
  return '';
}

// JWT algorithm names in lists, tables, comparisons and return values. Only a string that is exactly
// the name counts, so prose and error messages never match. This is a name, not a call: medium at most.
rule({
  nameOnly: true, id: 'jwt-asymmetric', langs: [...JS, ...PY], hints: ['rs256', 'rs384', 'rs512', 'ps256', 'ps384', 'ps512', 'es256', 'es384', 'es512', 'eddsa'],
  re: new RegExp(`['"\`](${JWT_ALGS})(?=['"\`])`),
  emit(m, ctx) {
    const before = ctx.text.slice(Math.max(0, m.index - 80), m.index);
    // First entry of `algorithms: [...]` and `alg: ...` is reported by the rule above.
    if (/\b(?:algorithms?|alg)['"]?\s*[:=]\s*\[?\s*$/.test(before)) return null;
    // TypeScript unions are types, and test titles are labels.
    if (/(?<!\|)\|\s*$/.test(before) || /^['"`]\s*\|(?!\|)/.test(ctx.text.slice(m.index + m[0].length, m.index + m[0].length + 20))) return null;
    if (/\b(?:describe|it|test|context|suite)(?:\.\w+)?\(\s*$/.test(before)) return null;
    const kind = m[1].startsWith('Ed') ? 'EdDSA' : m[1].startsWith('ES') ? 'ES256K?|ES384|ES512' : `${m[1].slice(0, 2)}(?:256|384|512)`;
    return listedBefore(ctx.text, m.index, kind) || repeatedBranch(ctx.text, m.index, kind) ? null : { alg: jwtAlg(m[1]) };
  },
  prim: 'signature', threat: 'shor-broken', rec: 'jwt', conf: 'medium', maxSeverity: 'medium', skipComments: true,
});

// SSH algorithm names (ssh2, paramiko, asyncssh option lists and tables). Names again, so capped.
const SSH_NAMES = [
  ['(?:ssh-rsa|rsa-sha2-(?:256|512))(?:-cert-v01@openssh\\.com)?', { ruleId: 'ssh-algorithm-name', alg: 'RSA (SSH)' }],
  ['ssh-dss(?:-cert-v01@openssh\\.com)?', { ruleId: 'ssh-algorithm-name', alg: 'DSA (SSH)' }],
  ['(?:sk-)?ecdsa-sha2-nistp(?:256|384|521)(?:-cert-v01)?(?:@openssh\\.com)?', { ruleId: 'ssh-algorithm-name', alg: 'ECDSA (SSH)' }],
  ['(?:sk-)?ssh-ed25519(?:-cert-v01)?(?:@openssh\\.com)?', { ruleId: 'ssh-algorithm-name', alg: 'Ed25519 (SSH)' }],
  ['diffie-hellman-group(?:-exchange|\\d+)-sha(?:1|256|512)', { ruleId: 'ssh-kex-name', alg: 'DH (SSH)', prim: 'key-exchange', hndl: true, rec: 'ssh' }],
  ['ecdh-sha2-nistp(?:256|384|521)|curve25519-sha256(?:@libssh\\.org)?', { ruleId: 'ssh-kex-name', alg: 'ECDH (SSH)', prim: 'key-exchange', hndl: true, rec: 'ssh' }],
  ['3des-cbc', { ruleId: 'weak-cipher', alg: '3DES (SSH)', prim: 'encryption', threat: 'classically-weak', rec: 'cipher' }],
];
rule({
  nameOnly: true, id: 'ssh-algorithm-name', langs: [...JS, ...PY], hints: ['ssh-', '-sha2-', 'diffie-hellman-group', 'curve25519-sha256', '3des-cbc'],
  re: new RegExp(`['"\`](${SSH_NAMES.map(([s]) => s).join('|')})(?=['"\`])`),
  emit(m, ctx) {
    const [source, result] = SSH_NAMES.find(([s]) => new RegExp(`^(?:${s})$`).test(m[1]));
    // Lists of what to switch off: paramiko disabled_algorithms, ssh2 { remove: [...] }.
    const before = ctx.text.slice(Math.max(0, m.index - 300), m.index);
    if (/\bdisabled_algorithms\b[^)]*$/.test(before) || /\bremove['"]?\s*:\s*\[?[^\]}]*$/.test(before)) return null;
    if (/\bstarts_?with\s*\([^)]*$/i.test(before)) return null; // sniffing the format of a key line
    // A key exchange list that already offers a PQ hybrid is a positive signal, not a finding.
    if (result.ruleId === 'ssh-kex-name' && PQ_GROUP.test(enclosingList(ctx.text, m.index))) return null;
    return listedBefore(ctx.text, m.index, source) || repeatedBranch(ctx.text, m.index, source) ? null : result;
  },
  prim: 'signature', threat: 'shor-broken', rec: 'ssh-key', conf: 'medium', maxSeverity: 'medium', skipComments: true,
});
// XML signature algorithm URIs (xml-crypto, node-saml, signxml).
rule({
  nameOnly: true, id: 'xmldsig-algorithm', langs: [...JS, ...PY], hints: ['xmldsig'],
  re: /['"`]http:\/\/www\.w3\.org\/\d{4}\/\d{2}\/xmldsig(?:-more)?#(?:(rsa|dsa|ecdsa)-(?:sha\d+|md5)|(sha1))['"`]/,
  emit: (m) => (m[2] ? { ruleId: 'weak-hash', alg: 'SHA-1', prim: 'hash', threat: 'classically-weak', rec: 'hash' } : { alg: `${m[1].toUpperCase()} (XML signature)` }),
  prim: 'signature', threat: 'shor-broken', rec: 'sig', conf: 'medium', maxSeverity: 'medium', skipComments: true,
});
// Textbook modular exponentiation g^x mod p, and the RFC 2409 / RFC 3526 MODP primes in hex.
rule({
  id: 'dh-keyexchange', langs: PY, hints: ['pow('],
  re: /(?<![\w.])pow\s*\(\s*(?:\w+\.)*(?:g|G|generator)\s*,\s*[A-Za-z_][\w.]*\s*,\s*(?:\w+\.)*(?:p|P|prime)\s*\)/,
  alg: 'DH or ElGamal (modular exponentiation)', prim: 'key-exchange', threat: 'shor-broken', hndl: true, rec: 'kex', conf: 'medium', maxSeverity: 'high', skipComments: true,
});
rule({
  id: 'dh-params', langs: [...JS, ...PY], hints: ['ffffffffffffffffc90fdaa22168c234'], re: /ffffffffffffffffc90fdaa22168c234/i,
  alg: 'DH (MODP group)', prim: 'key-exchange', threat: 'shor-broken', hndl: true, rec: 'kex', conf: 'medium', maxSeverity: 'high', skipComments: true,
});

// ===== JavaScript / TypeScript: more library entry points =====
rule({
  id: 'node-keygen-wrapped', langs: JS, hints: ['generatekeypair'],
  // promisify(generateKeyPair)('rsa', ...), generateKeyPairAsync('rsa', ...), jose generateKeyPair('RS256')
  re: new RegExp(`\\bgenerateKeyPair(?:\\s*\\)\\s*\\(|(?:Async|Promise|P)?\\s*\\()\\s*['"\`](?:(rsa|rsa-pss|ec|dsa|dh|ed25519|ed448|x25519|x448)|(${JWT_ALGS}))['"\`]`),
  emit(m, ctx) {
    if (m[2]) return { ruleId: 'jwt-asymmetric', alg: jwtAlg(m[2]), prim: 'signature', rec: 'jwt' };
    if (/^generateKeyPair\s*\(/.test(m[0])) return null; // plain call: node-keygen above
    if (m[1] === 'ec') {
      const curve = normCurve((/namedCurve\s*:\s*['"`]([\w-]+)['"`]/.exec(ctx.after(400)) || [])[1]);
      const u = ecUsage(ctx);
      return { ruleId: u.kind === 'ECDH' ? 'ecdh-keygen' : 'ecdsa-keygen', alg: `${u.kind}${curve ? ' ' + curve : ''}`, prim: u.prim, hndl: u.hndl, rec: u.rec };
    }
    if (m[1] === 'rsa') return { ruleId: 'rsa-keygen', alg: rsaLabel(num(/modulusLength\s*:\s*(\d{3,5})/, ctx.after(400))), ...rsaUsage(ctx) };
    const kex = /^(?:dh|x)/.test(m[1]);
    const alg = { 'rsa-pss': 'RSA', dsa: 'DSA', dh: 'DH', ed25519: 'Ed25519', ed448: 'Ed448', x25519: 'X25519', x448: 'X448' }[m[1]];
    const id = { 'rsa-pss': 'rsa', dsa: 'dsa', dh: 'dh', ed25519: 'eddsa', ed448: 'eddsa' }[m[1]] || 'ecdh';
    return { ruleId: `${id}-keygen`, alg, prim: kex ? 'key-exchange' : 'signature', hndl: kex, rec: kex ? 'kex' : 'sig' };
  },
  threat: 'shor-broken',
});
rule({
  id: 'node-oneshot-sign', langs: JS, hints: ['crypto.sign', 'crypto.verify'],
  re: /\bcrypto\.(?:sign|verify)\s*\(\s*(null|undefined|['"`](?:RSA-)?SHA-?\d+['"`])\s*,/i,
  emit(m) {
    if (/^(?:null|undefined)$/i.test(m[1])) return { ruleId: 'eddsa-sign', alg: 'Ed25519 or Ed448' };
    return /rsa/i.test(m[1]) ? { ruleId: 'rsa-sign', alg: 'RSA' } : { ruleId: 'rsa-sign', alg: 'RSA or ECDSA (key-dependent)' };
  },
  prim: 'signature', threat: 'shor-broken', rec: 'sig', conf: 'medium',
});
rule({
  id: 'node-sign', langs: JS, hints: ['createsign', 'createverify'],
  // Digest passed in a variable or built at run time. The quoted form is handled above.
  re: /\bcrypto\.create(?:Sign|Verify)\s*\(\s*(?:[A-Za-z_$]|`[^`\n]*\$\{)/,
  emit: () => ({ ruleId: 'rsa-sign', alg: 'RSA or ECDSA (key-dependent)' }),
  prim: 'signature', threat: 'shor-broken', rec: 'sig', conf: 'medium',
});
rule({
  nameOnly: true, id: 'rsa-sign', langs: JS, hints: ['rsa-sha', 'withrsa', 'withecdsa', 'withdsa'],
  // OpenSSL digest names and jsrsasign names held in constants, tables and options.
  re: /(?<!create(?:Sign|Verify)\s*\(\s*)['"`](?:RSA-SHA(?:1|224|256|384|512)|SHA(?:1|224|256|384|512)with(RSA|ECDSA|DSA)(?:andMGF1)?)['"`]/,
  emit: (m) => ({ ruleId: `${(m[1] || 'RSA').toLowerCase()}-sign`, alg: m[1] || 'RSA' }),
  prim: 'signature', threat: 'shor-broken', rec: 'sig', conf: 'medium', maxSeverity: 'medium', skipComments: true,
});
rule({
  id: 'ecdh-keyexchange', langs: JS, hints: ['crypto.diffiehellman'], re: /\bcrypto\.diffieHellman\s*\(/,
  alg: 'ECDH or DH (key-dependent)', prim: 'key-exchange', threat: 'shor-broken', hndl: true, rec: 'kex',
});
rule({
  id: 'webcrypto', langs: JS, hints: ['rsassa-pkcs1-v1_5', 'rsa-oaep', 'rsa-pss', 'ecdsa', 'ecdh'],
  // WebCrypto algorithm objects kept in a file that never touches crypto.subtle itself.
  guard: (t) => !/\bsubtle\b|webcrypto|SubtleCrypto/.test(t),
  re: /\bname\s*:\s*['"`](?:(RSASSA-PKCS1-v1_5|RSA-PSS|RSA-OAEP)|(ECDSA|ECDH)['"`]\s*,\s*namedCurve\s*:\s*['"`](P-\d{3}))['"`]/,
  emit(m) {
    if (m[1] === 'RSA-OAEP') return { ruleId: 'rsa-encrypt', alg: 'RSA', prim: 'encryption', hndl: true, rec: 'pke' };
    if (m[2] === 'ECDH') return { ruleId: 'ecdh-keyexchange', alg: `ECDH ${m[3]}`, prim: 'key-exchange', hndl: true, rec: 'kex' };
    return m[1] ? { ruleId: 'rsa-sign', alg: 'RSA' } : { ruleId: 'ecdsa-sign', alg: `ECDSA ${m[3]}` };
  },
  prim: 'signature', threat: 'shor-broken', rec: 'sig', conf: 'medium', maxSeverity: 'high',
});
rule({
  id: 'node-forge-api', langs: JS, hints: ['pki.', 'md.md5', 'md.sha1'],
  guard: (t) => /\bforge\b/.test(t),
  re: /\b(?:pki\.(?:rsa\.)?(?:(?:private|public)KeyFrom(?:Pem|Asn1)|decryptRsaPrivateKey|setRsaPublicKey)|md\.(md5|sha1)\.create)\s*\(/,
  emit(m, ctx) {
    if (m[1]) return { ruleId: 'weak-hash', alg: m[1] === 'md5' ? 'MD5' : 'SHA-1', prim: 'hash', threat: 'classically-weak', rec: 'hash' };
    return { ruleId: 'rsa-key-load', alg: 'RSA', ...rsaUsage(ctx) };
  },
  prim: 'signature', threat: 'shor-broken', rec: 'sig', conf: 'medium',
});
rule({
  id: 'ecdsa-keygen', langs: JS, hints: ['elliptic'], re: /\bnew\s+(?:(ec)|(?:elliptic\.)?eddsa)\s*\(\s*['"`]([\w-]+)['"`]/,
  guard: (t) => /['"`]elliptic['"`]/.test(t),
  emit(m, ctx) {
    if (!m[1]) return { ruleId: 'eddsa-keygen', alg: 'Ed25519' };
    const u = ecUsage(ctx);
    return { ruleId: u.kind === 'ECDH' ? 'ecdh-keygen' : 'ecdsa-keygen', alg: `${u.kind} ${normCurve(m[2])}`, prim: u.prim, hndl: u.hndl, rec: u.rec };
  },
  prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
rule({
  id: 'jsrsasign-keygen', langs: JS, hints: ['keyutil.generatekeypair'], re: /\bKEYUTIL\.generateKeypair\s*\(\s*['"`](RSA|EC)['"`]\s*,\s*['"`]?([\w-]+)/,
  emit: (m) => (m[1] === 'RSA' ? { ruleId: 'rsa-keygen', alg: rsaLabel(Number(m[2]) || null) } : { ruleId: 'ecdsa-keygen', alg: `ECDSA ${normCurve(m[2])}` }),
  prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
rule({
  id: 'sodium-classical', langs: JS, hints: ['crypto_sign', 'crypto_box', 'crypto_kx', 'crypto_scalarmult'],
  re: /\.crypto_(sign|box|kx|scalarmult)(?:_(?:keypair|seed_keypair|detached|verify_detached|open|easy|open_easy|seal|seal_open|client_session_keys|server_session_keys|base))?\s*\(/,
  emit: (m) => (m[1] === 'sign' ? { ruleId: 'eddsa-sign', alg: 'Ed25519', prim: 'signature', rec: 'sig' } : { ruleId: 'ecdh-keyexchange', alg: 'X25519', prim: 'key-exchange', hndl: true, rec: 'kex' }),
  threat: 'shor-broken',
});
rule({
  id: 'weak-hash', langs: JS, hints: ['subtle.digest', 'crypto.hash'],
  re: /\b(?:subtle\.digest\s*\(\s*(?:\{\s*name\s*:\s*)?|crypto\.hash\s*\(\s*)['"`](SHA-?1|MD5)['"`]/i,
  emit: (m) => ({ alg: /md5/i.test(m[1]) ? 'MD5' : 'SHA-1' }),
  prim: 'hash', threat: 'classically-weak', rec: 'hash',
});
rule({
  id: 'weak-hash', langs: JS, hints: ['algorithm', 'hashalg'],
  // Digest chosen by an option or a default: { algorithm: 'sha1' }, algorithm || 'sha1'.
  re: /\b(?:hash|signature|digest)?(?:algorithm|HashAlg|hashAlg)['"]?\s*(?::|=|\|\||\?\?)\s*['"`](md5|sha-?1)['"`]/i,
  guard: (t) => !/hmac|[th]otp|authenticator/i.test(t), // HMAC-SHA1 does not depend on collision resistance
  emit: (m) => ({ alg: /md5/i.test(m[1]) ? 'MD5' : 'SHA-1' }),
  prim: 'hash', threat: 'classically-weak', rec: 'hash', conf: 'medium', skipComments: true,
});
rule({
  id: 'weak-hash', langs: JS, hints: ['cryptojs.', "md5'", 'md5"', "sha1'", 'sha1"'],
  // CryptoJS.MD5(...), and the default export of the md5 / sha1 packages.
  re: /\bCryptoJS\.(MD5|SHA1)\s*\(|\b(?:import\s+\w+\s+from\s+|require\s*\(\s*)['"`](?:crypto-js\/|js-|blueimp-)?(md5|sha1)(?:\.js)?['"`]/,
  emit: (m) => ({ alg: /md5/i.test(m[1] || m[2]) ? 'MD5' : 'SHA-1', conf: m[1] ? 'high' : 'medium' }),
  prim: 'hash', threat: 'classically-weak', rec: 'hash',
});
rule({
  id: 'weak-cipher', langs: JS, hints: ['cryptojs.'], re: /\bCryptoJS\.(?:(DES|TripleDES|RC4)\.(?:en|de)crypt\s*\(|mode\.(ECB)\b)/,
  emit: (m) => (m[2] ? { ruleId: 'ecb-mode', alg: 'AES-ECB', rec: 'ecb' } : { alg: m[1] === 'TripleDES' ? '3DES' : m[1] }),
  prim: 'encryption', threat: 'classically-weak', rec: 'cipher',
});
rule({
  id: 'symmetric-cipher', langs: JS, hints: ['des-', 'aes-', 'rc4', 'bf-'],
  // Cipher name kept in a constant and passed to createCipheriv by name.
  guard: (t) => /\bcreate(?:Dec|C)ipher/.test(t),
  re: /(?<![=!])[:=]\s*['"`](des-(?:ede3?-)?(?:cbc|ecb|cfb|ofb)|des-ede3|rc4|bf-(?:cbc|ecb)|aes-(?:128|192|256)-ecb|aes-128-(?:cbc|gcm|ctr))['"`]/,
  emit(m) {
    const c = classifyCipher(m[1]);
    return c && { alg: c.alg, threat: c.threat, rec: c.rec, ruleId: c.rec === 'ecb' ? 'ecb-mode' : c.rec === 'aes128' ? 'aes-128' : 'weak-cipher' };
  },
  prim: 'encryption', threat: 'classically-weak', rec: 'cipher', conf: 'medium', skipComments: true,
});

// ===== Python =====
rule({
  id: 'rsa-keygen', langs: PY, hints: ['generate_private_key', 'rsa.newkeys', 'rsa.generate', '.generate('],
  re: /\b(?:rsa\.generate_private_key\s*\(|rsa\.newkeys\s*\(\s*(\d{3,5})|RSA\.generate\s*\(\s*(\d{3,5})?)/,
  emit(m, ctx) {
    const bits = m[1] || m[2] || num(/key_size\s*=\s*(\d{3,5})/, ctx.after(200));
    return { alg: rsaLabel(bits ? Number(bits) : null), ...rsaUsage(ctx) };
  },
  prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
rule({
  id: 'ecdsa-keygen', langs: PY, hints: ['ec.generate_private_key', 'ecc.generate'],
  re: /\b(?:ec\.generate_private_key\s*\(\s*(?:curve\s*=\s*)?(?:ec\.)?(\w+)|ECC\.generate\s*\(\s*curve\s*=\s*['"]([\w-]+)['"])/,
  emit(m, ctx) {
    const curve = normCurve(m[1] || m[2]);
    const u = ecUsage(ctx);
    return { ruleId: u.kind === 'ECDH' ? 'ecdh-keygen' : 'ecdsa-keygen', alg: `${u.kind} ${curve}`, prim: u.prim, hndl: u.hndl, rec: u.rec };
  },
  prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
rule({
  id: 'dsa-keygen', langs: PY, hints: ['dsa.generate', 'dsa.generate_private_key'],
  re: /\b(?:dsa\.generate_(?:private_key|parameters)|DSA\.generate)\s*\(/,
  alg: 'DSA', prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
rule({
  id: 'dh-keyexchange', langs: PY, hints: ['dh.generate_parameters', 'dhparameternumbers'], re: /\bdh\.(?:generate_parameters|DHParameterNumbers)\s*\(/,
  emit: (m, ctx) => ({ alg: (() => { const b = num(/key_size\s*=\s*(\d{3,5})/, ctx.after(120)); return b ? `DH-${b}` : 'DH'; })() }),
  prim: 'key-exchange', threat: 'shor-broken', hndl: true, rec: 'kex',
});
rule({
  id: 'ecdh-keygen', langs: PY, hints: ['privatekey.generate', 'privatekey.from_private_bytes'],
  re: /\b(X25519|X448|Ed25519|Ed448)PrivateKey\.(?:generate|from_private_bytes)\s*\(/,
  emit: (m) => (m[1].startsWith('X') ? { alg: m[1], prim: 'key-exchange', hndl: true, rec: 'kex' } : { ruleId: 'eddsa-keygen', alg: m[1], prim: 'signature', hndl: false, rec: 'sig' }),
  threat: 'shor-broken',
});
rule({
  id: 'rsa-encrypt', langs: PY, hints: ['oaep', 'pkcs1_oaep'], re: /\b(?:padding\.OAEP|PKCS1_OAEP\.new)\s*\(/,
  alg: 'RSA', prim: 'encryption', threat: 'shor-broken', hndl: true, rec: 'pke',
});
rule({
  id: 'rsa-sign', langs: PY, hints: ['pkcs1v15', 'pkcs1_15', 'pss', 'pkcs1_v1_5'],
  re: /\b(?:padding\.(?:PKCS1v15|PSS)|pkcs1_15\.new|pss\.new|PKCS1_v1_5\.new)\s*\(/,
  emit(m, ctx) {
    const line = ctx.lineText;
    const cipherV15 = /PKCS1_v1_5\.new/.test(m[0]) && /from\s+Crypto(?:dome)?\.Cipher\s+import[^\n]*PKCS1_v1_5/.test(ctx.text);
    if (cipherV15 || /encrypt|decrypt/i.test(line)) return { ruleId: 'rsa-encrypt', prim: 'encryption', hndl: true, rec: 'pke' };
    return {};
  },
  alg: 'RSA', prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
rule({
  id: 'ecdsa-sign', langs: PY, hints: ['ec.ecdsa', 'dss.new'], re: /\b(?:ec\.ECDSA|DSS\.new)\s*\(/,
  emit: (m) => ({ alg: m[0].startsWith('DSS') ? 'ECDSA or DSA' : 'ECDSA' }),
  prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
rule({
  id: 'ecdh-keyexchange', langs: PY, hints: ['ec.ecdh'], re: /\bec\.ECDH\s*\(/,
  alg: 'ECDH', prim: 'key-exchange', threat: 'shor-broken', hndl: true, rec: 'kex',
});
rule({
  id: 'paramiko-key', langs: PY, hints: ['rsakey', 'dsskey', 'ecdsakey', 'ed25519key'],
  re: /(?<!\bclass\s+)\b(?:paramiko\.)?(RSAKey|DSSKey|ECDSAKey|Ed25519Key)(?:\.(?:generate|from_private_key(?:_file)?)\s*\(|\s*\()/,
  guard: (t) => /paramiko/.test(t),
  emit: (m, ctx) => ({ alg: { RSAKey: rsaLabel(num(/bits\s*=\s*(\d{3,5})|generate\s*\(\s*(\d{3,5})/, ctx.after(80))), DSSKey: 'DSA', ECDSAKey: 'ECDSA', Ed25519Key: 'Ed25519' }[m[1]] }),
  prim: 'signature', threat: 'shor-broken', rec: 'ssh-key',
});
rule({
  id: 'ssh-legacy-hostkey', langs: PY, hints: ['disabled_algorithms'],
  re: /\bdisabled_algorithms\s*=\s*\{[^}]*["']rsa-sha2-(?:256|512)["']/,
  guard: (t) => /paramiko/.test(t),
  alg: 'RSA with SHA-1 (ssh-rsa)', prim: 'signature', threat: 'classically-weak', rec: 'ssh-key',
});
rule({
  id: 'pycryptodome-import', langs: PY, hints: ['crypto.publickey', 'cryptodome.publickey'],
  re: /\bfrom\s+Crypto(?:dome)?\.PublicKey\s+import\s+([\w, ]+)/,
  emit(m) {
    const names = m[1].split(/[\s,]+/).filter((x) => /^(RSA|ECC|DSA|ElGamal)$/.test(x));
    return names.map((n) => ({ alg: n === 'ECC' ? 'ECDSA' : n, rec: 'sig' }));
  },
  prim: 'signature', threat: 'shor-broken', conf: 'medium', fallback: true,
});
rule({
  id: 'weak-hash', langs: PY, hints: ['md5', 'sha1'],
  re: /\b(?:hashlib\.(md5|sha1)\s*\(|hashlib\.new\s*\(\s*['"](md5|sha1)['"]|hashes\.(MD5|SHA1)\s*\(|(MD5|SHA1)\.new\s*\()/,
  emit(m, ctx) {
    const a = (m[1] || m[2] || m[3] || m[4]).toLowerCase() === 'md5' ? 'MD5' : 'SHA-1';
    const nonSec = /usedforsecurity\s*=\s*False/.test(callText(ctx.text, m.index));
    return { alg: a, conf: nonSec ? 'low' : 'high' };
  },
  prim: 'hash', threat: 'classically-weak', rec: 'hash',
});
rule({
  id: 'weak-cipher', langs: PY, hints: ['des', 'arc4', 'arc2', 'blowfish', 'tripledes', 'mode_ecb', 'algorithms.'],
  re: /\b(?:(DES3?|ARC4|ARC2|Blowfish)\.new\s*\(|algorithms\.(TripleDES|ARC4|Blowfish|CAST5|IDEA|SEED)\s*\(|AES\.new\s*\([^)\n]*AES\.(MODE_ECB)|modes\.(ECB)\s*\()/,
  emit(m) {
    if (m[3] || m[4]) return { ruleId: 'ecb-mode', alg: 'AES-ECB', rec: 'ecb' };
    const n = m[1] || m[2];
    const map = { DES: 'DES', DES3: '3DES', TripleDES: '3DES', ARC4: 'RC4', ARC2: 'RC2' };
    return { alg: map[n] || n };
  },
  prim: 'encryption', threat: 'classically-weak', rec: 'cipher',
});
rule({
  id: 'tls-legacy-protocol', langs: PY, hints: ['protocol_', 'tlsversion'],
  re: /\b(?:ssl\.PROTOCOL_(SSLv2|SSLv3|TLSv1|TLSv1_1)|TLSVersion\.(SSLv3|TLSv1|TLSv1_1))\b/,
  emit: (m) => ({ alg: (m[1] || m[2]).replace('_1', '.1') }),
  prim: 'protocol', threat: 'classically-weak', rec: 'tls-legacy',
});

// ===== Python: names resolved through the imports of the file =====
// `from cryptography.hazmat.primitives.asymmetric.ec import ECDSA`, `... import padding as asym_padding`
// and `import hashlib as hl` all give a local name for a library name. A call only counts when its
// first segment was imported, so a local function with the same name is never reported.
const PY_IMPORT = /^[ \t]*(?:from[ \t]+([\w.]+)[ \t]+import[ \t]+(\([^)]{0,4000}\)|(?:[^\n\\#;]|\\\r?\n)+)|import[ \t]+([\w., \t]+))/gm;
let pyMemo = { text: null };
function pyImports(text) {
  if (pyMemo.text === text) return pyMemo;
  const names = new Map();
  const ranges = [];
  for (const m of text.matchAll(PY_IMPORT)) {
    ranges.push([m.index, m.index + m[0].length]);
    const list = (m[2] || m[3]).replace(/#[^\n]*/g, '').replace(/[()\\]/g, ' ');
    for (const item of list.split(',')) {
      const p = /^\s*([\w.]+)(?:\s+as\s+(\w+))?\s*$/.exec(item);
      if (!p) continue;
      if (m[1]) names.set(p[2] || p[1], `${m[1]}.${p[1]}`);
      else if (p[2]) names.set(p[2], p[1]);
      else names.set(p[1].split('.')[0], p[1].split('.')[0]);
    }
  }
  pyMemo = { text, names, ranges };
  return pyMemo;
}
/** Regex for `name(` or `alias.name(`: group 1 = qualifier with its dot, group 2 = name. */
const pyCall = (names, tail = '\\s*\\(') => new RegExp(`(?<![\\w.])((?:[A-Za-z_]\\w*\\.){0,6})(${names})${tail}`);
/** Fully qualified library name of a pyCall match, or null when it was not imported. */
function pyResolve(m, ctx) {
  const { names, ranges } = pyImports(ctx.text);
  if (ranges.some(([a, b]) => m.index >= a && m.index < b)) return null;
  const [head, ...rest] = (m[1] + m[2]).split('.');
  return names.has(head) ? [names.get(head), ...rest].join('.') : null;
}
/** Is column `col` of a line inside a quoted string? Good enough for one line of code. */
function inString(line, col) {
  let q = '';
  for (let i = 0; i < col; i++) {
    const c = line[i];
    if (q && c === '\\') i++;
    else if (q ? c === q : c === '"' || c === "'") q = q ? '' : c;
  }
  return q !== '';
}
/** An imported name that is only compared, type-checked, annotated or mentioned in a message. */
function onlyMentioned(m, ctx) {
  const lineStart = ctx.text.lastIndexOf('\n', m.index) + 1;
  const before = ctx.text.slice(Math.max(0, m.index - 120), m.index);
  return inString(ctx.lineText, m.index - lineStart) || /\bisinstance\s*\([^)]*$|\bis\s+(?:not\s+)?$|\bUnion\[[^\]]*$/.test(before);
}
const PYCA = /^cryptography\.hazmat\./;
const PYCRYPTO = /^Crypto(?:dome)?\./;

rule({
  id: 'rsa-keygen', langs: PY, hints: ['cryptography.hazmat'],
  re: pyCall('generate_private_key|RSAPublicNumbers|RSAPrivateNumbers'),
  emit(m, ctx) {
    const q = pyResolve(m, ctx);
    if (!q || !PYCA.test(q) || !/\.rsa\.\w+$/.test(q)) return null;
    const gen = m[2] === 'generate_private_key';
    return { ruleId: gen ? 'rsa-keygen' : 'rsa-key-load', alg: rsaLabel(gen ? num(/key_size\s*=\s*(\d{3,5})/, ctx.after(200)) : null), ...rsaUsage(ctx) };
  },
  threat: 'shor-broken',
});
rule({
  id: 'ecdsa-keygen', langs: PY, hints: ['cryptography.hazmat'],
  re: pyCall('generate_private_key|derive_private_key|EllipticCurvePublicNumbers|EllipticCurvePrivateNumbers|EllipticCurvePublicKey\\.from_encoded_point'),
  emit(m, ctx) {
    const q = pyResolve(m, ctx);
    if (!q || !PYCA.test(q) || !/\.ec\.[\w.]+$/.test(q)) return null;
    const u = ecUsage(ctx);
    const gen = m[2] === 'generate_private_key';
    const curve = gen ? normCurve((/\b(SECP\w+|SECT\w+|Brainpool\w+)/.exec(ctx.after(120)) || [])[1]) : null;
    return { ruleId: !gen ? 'ec-key-load' : u.kind === 'ECDH' ? 'ecdh-keygen' : 'ecdsa-keygen', alg: `${u.kind}${curve ? ' ' + curve : ''}`, prim: u.prim, hndl: u.hndl, rec: u.rec };
  },
  threat: 'shor-broken',
});
rule({
  id: 'ec-curve', langs: PY, hints: ['cryptography.hazmat'], re: pyCall('SECP(?:192R1|224R1|256R1|256K1|384R1|521R1)', '\\b'),
  // A curve chosen away from the key generation call: a default argument, a table, a variable.
  emit(m, ctx) {
    const q = pyResolve(m, ctx);
    if (!q || !PYCA.test(q)) return null;
    if (onlyMentioned(m, ctx) || /EllipticCurve\w+\s*\(/.test(ctx.lineText)) return null;
    if (/\b(?:generate_private_key|derive_private_key|EllipticCurve\w+(?:\.\w+)?)\s*\([^)]*$/.test(ctx.text.slice(Math.max(0, m.index - 160), m.index))) return null;
    const u = ecUsage(ctx);
    return { alg: `${u.kind} ${normCurve(m[2])}`, prim: u.prim, hndl: u.hndl, rec: u.rec };
  },
  threat: 'shor-broken', conf: 'medium', maxSeverity: 'high', skipComments: true,
});
rule({
  id: 'ecdsa-sign', langs: PY, hints: ['cryptography.hazmat'], re: pyCall('ECDSA|ECDH'),
  emit(m, ctx) {
    const q = pyResolve(m, ctx);
    if (!q || !PYCA.test(q)) return null;
    return m[2] === 'ECDSA' ? { alg: 'ECDSA', prim: 'signature', rec: 'sig' } : { ruleId: 'ecdh-keyexchange', alg: 'ECDH', prim: 'key-exchange', hndl: true, rec: 'kex' };
  },
  threat: 'shor-broken',
});
rule({
  id: 'dsa-keygen', langs: PY, hints: ['cryptography.hazmat'],
  re: pyCall('generate_private_key|generate_parameters|DSA(?:Public|Private|Parameter)Numbers|DH(?:Public|Private|Parameter)Numbers'),
  emit(m, ctx) {
    const q = pyResolve(m, ctx);
    if (!q || !PYCA.test(q)) return null;
    if (/\.dsa\.\w+$/.test(q)) return { alg: 'DSA', prim: 'signature', rec: 'sig' };
    return /\.dh\.\w+$/.test(q) ? { ruleId: 'dh-keyexchange', alg: 'DH', prim: 'key-exchange', hndl: true, rec: 'kex' } : null;
  },
  threat: 'shor-broken',
});
rule({
  id: 'ecdh-key-load', langs: PY, hints: ['publickey.from_public_bytes'], re: /\b(X25519|X448|Ed25519|Ed448)PublicKey\.from_public_bytes\s*\(/,
  emit: (m) => (m[1].startsWith('X') ? { alg: m[1], prim: 'key-exchange', hndl: true, rec: 'kex' } : { ruleId: 'eddsa-key-load', alg: m[1], prim: 'signature', rec: 'sig' }),
  threat: 'shor-broken',
});
rule({
  id: 'ecdh-keyexchange', langs: PY, hints: ['cryptography.hazmat'], re: /\.exchange\s*\(\s*(?=[A-Za-z_][\w.]*\s*\))/,
  // private_key.exchange(peer) with one argument is X25519, X448 or DH in pyca/cryptography.
  emit(m, ctx) {
    const mods = [...pyImports(ctx.text).names.values()].filter((q) => PYCA.test(q));
    const x = mods.map((q) => /\.(x25519|x448)(?:\.|$)/.exec(q)).find(Boolean);
    return x ? { alg: x[1].toUpperCase() } : null;
  },
  prim: 'key-exchange', threat: 'shor-broken', hndl: true, rec: 'kex', conf: 'medium',
});
rule({
  id: 'rsa-sign', langs: PY, hints: ['cryptography.hazmat'], re: pyCall('OAEP|PKCS1v15|PSS'),
  emit(m, ctx) {
    const q = pyResolve(m, ctx);
    if (!q || !PYCA.test(q)) return null;
    if (m[2] === 'OAEP' || (m[2] === 'PKCS1v15' && /encrypt|decrypt/i.test(ctx.lineText))) return { ruleId: 'rsa-encrypt', prim: 'encryption', hndl: true, rec: 'pke' };
    return {};
  },
  alg: 'RSA', prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
rule({
  id: 'pycryptodome-key', langs: PY, hints: ['crypto.', 'cryptodome.'],
  re: pyCall('import_key|importKey|construct|generate|new', '\\s*\\('),
  emit(m, ctx) {
    const q = pyResolve(m, ctx);
    if (!q || !PYCRYPTO.test(q)) return null;
    const k = /\.PublicKey\.(RSA|ECC|DSA|ElGamal)\.(\w+)$/.exec(q);
    if (k) {
      if (k[1] === 'RSA') return { ruleId: k[2] === 'generate' ? 'rsa-keygen' : 'rsa-key-load', alg: rsaLabel(k[2] === 'generate' ? num(/\(\s*(?:bits\s*=\s*)?(\d{3,5})/, ctx.after(120)) : null), ...rsaUsage(ctx) };
      if (k[1] === 'ECC') return { ruleId: k[2] === 'generate' ? 'ecdsa-keygen' : 'ec-key-load', alg: `ECDSA${k[2] === 'generate' ? ' ' + (normCurve((/curve\s*=\s*['"]([\w-]+)/.exec(ctx.after(120)) || [])[1]) || '') : ''}`.trim() };
      return k[1] === 'DSA' ? { ruleId: 'dsa-keygen', alg: 'DSA' } : { ruleId: 'elgamal-keygen', alg: 'ElGamal', prim: 'encryption', hndl: true, rec: 'pke' };
    }
    const s = /\.(Signature|Cipher|Hash)\.(\w+)\.new$/.exec(q);
    if (!s) return null;
    if (s[1] === 'Signature') {
      if (/^(?:pkcs1_15|pss|PKCS1_v1_5|PKCS1_PSS)$/.test(s[2])) return { ruleId: 'rsa-sign', alg: 'RSA' };
      if (s[2] === 'eddsa') return { ruleId: 'eddsa-sign', alg: 'Ed25519 or Ed448' };
      return s[2] === 'DSS' ? { ruleId: 'ecdsa-sign', alg: 'ECDSA or DSA' } : null;
    }
    if (s[1] === 'Hash') return /^(?:MD5|SHA1?|MD4|MD2)$/.test(s[2]) ? { ruleId: 'weak-hash', alg: s[2].startsWith('SHA') ? 'SHA-1' : s[2], prim: 'hash', threat: 'classically-weak', rec: 'hash' } : null;
    if (/^PKCS1_/.test(s[2])) return { ruleId: 'rsa-encrypt', alg: 'RSA', prim: 'encryption', hndl: true, rec: 'pke' };
    const weak = { DES: 'DES', DES3: '3DES', ARC4: 'RC4', ARC2: 'RC2', Blowfish: 'Blowfish' }[s[2]];
    return weak ? { ruleId: 'weak-cipher', alg: weak, prim: 'encryption', threat: 'classically-weak', rec: 'cipher' } : null;
  },
  prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
rule({
  id: 'weak-hash', langs: PY, hints: ['md5', 'sha1'],
  // hashlib and pyca hashes by imported name, called or passed as a value ({"sha1": sha1}).
  re: pyCall('md5|sha1|MD5|SHA1', '(?![\\w.\'"])(?!\\s*=(?!=))'),
  emit(m, ctx) {
    const q = pyResolve(m, ctx);
    const called = /^\s*\(/.test(ctx.text.slice(m.index + m[0].length, m.index + m[0].length + 5));
    if (!q || !/^(?:hashlib\.(?:md5|sha1)|cryptography\.hazmat\.primitives\.hashes\.(?:MD5|SHA1))$/.test(q)) return null;
    // HMAC does not depend on collision resistance.
    if (onlyMentioned(m, ctx) || /hmac|digestmod|\(\)\.digest_size/i.test(ctx.lineText) || /\bhmac\.new\s*\([^)]*$/.test(ctx.text.slice(Math.max(0, m.index - 160), m.index))) return null;
    const nonSec = /usedforsecurity\s*=\s*False/.test(callText(ctx.text, m.index));
    return { alg: /md5/i.test(m[2]) ? 'MD5' : 'SHA-1', conf: nonSec ? 'low' : called ? 'high' : 'medium' };
  },
  prim: 'hash', threat: 'classically-weak', rec: 'hash', skipComments: true,
});
rule({
  id: 'weak-hash', langs: PY, hints: ['hashlib'],
  // An aliased import (`from hashlib import md5 as _md5`) and hashlib.file_digest(f, "md5").
  re: /^[ \t]*from[ \t]+hashlib[ \t]+import[^\n]*?\b(md5|sha1)[ \t]+as[ \t]+(?!(?:md5|sha1)\b)|\bhashlib\.file_digest\s*\([^\n]{0,300}?['"](md5|sha1)['"]/m,
  emit: (m) => ({ alg: (m[1] || m[2]) === 'md5' ? 'MD5' : 'SHA-1' }),
  prim: 'hash', threat: 'classically-weak', rec: 'hash', conf: 'medium',
});
rule({
  id: 'weak-cipher', langs: PY, hints: ['cryptography.hazmat'],
  re: pyCall('TripleDES|ARC4|Blowfish|CAST5|IDEA|SEED|ECB', '(?![\\w.\'"])(?!\\s*=(?!=))'),
  emit(m, ctx) {
    const q = pyResolve(m, ctx);
    if (!q || !/^cryptography\.hazmat\.(?:primitives|decrepit)\.ciphers\./.test(q) || onlyMentioned(m, ctx)) return null;
    if (m[2] === 'ECB') return { ruleId: 'ecb-mode', alg: 'AES-ECB', rec: 'ecb' };
    return { alg: { TripleDES: '3DES', ARC4: 'RC4' }[m[2]] || m[2] };
  },
  prim: 'encryption', threat: 'classically-weak', rec: 'cipher', skipComments: true,
});
rule({
  id: 'tls-legacy-protocol', langs: PY, hints: ['protocol_'], re: pyCall('PROTOCOL_(?:SSLv2|SSLv3|TLSv1_1|TLSv1)', '\\b'),
  emit(m, ctx) {
    const q = pyResolve(m, ctx);
    return q && /^ssl\./.test(q) ? { alg: m[2].replace('PROTOCOL_', '').replace('_1', '.1') } : null;
  },
  prim: 'protocol', threat: 'classically-weak', rec: 'tls-legacy',
});
rule({
  id: 'nacl-classical', langs: PY, hints: ['nacl'], re: pyCall('SigningKey|VerifyKey|PrivateKey|PublicKey|Box|SealedBox', '(?:\\.generate)?\\s*\\('),
  emit(m, ctx) {
    const q = pyResolve(m, ctx);
    if (!q || !/^nacl\./.test(q)) return null;
    return /Signing|Verify/.test(m[2]) ? { ruleId: 'eddsa-sign', alg: 'Ed25519', prim: 'signature', rec: 'sig' } : { ruleId: 'ecdh-keyexchange', alg: 'X25519', prim: 'key-exchange', hndl: true, rec: 'kex' };
  },
  threat: 'shor-broken',
});
rule({
  id: 'python-ecdsa', langs: PY, hints: ['ecdsa'], re: pyCall('SigningKey|VerifyingKey|ECDH', '(?:\\.(?:generate|from_\\w+))?\\s*\\('),
  emit(m, ctx) {
    const q = pyResolve(m, ctx);
    if (!q || !/^ecdsa\./.test(q)) return null;
    return m[2] === 'ECDH' ? { ruleId: 'ecdh-keyexchange', alg: 'ECDH', prim: 'key-exchange', hndl: true, rec: 'kex' } : { ruleId: 'ecdsa-sign', alg: 'ECDSA' };
  },
  prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
rule({
  id: 'python-rsa', langs: PY, hints: ['rsa.', 'import rsa', 'from rsa'], re: pyCall('sign|verify|encrypt|decrypt|newkeys'),
  emit(m, ctx) {
    const q = pyResolve(m, ctx);
    if (!q || !/^rsa\.\w+$/.test(q)) return null;
    if (m[2] === 'newkeys') return { ruleId: 'rsa-keygen', alg: rsaLabel(num(/newkeys\s*\(\s*(\d{3,5})/, ctx.after(80))), ...rsaUsage(ctx) };
    return /crypt/.test(m[2]) ? { ruleId: 'rsa-encrypt', prim: 'encryption', hndl: true, rec: 'pke' } : { ruleId: 'rsa-sign' };
  },
  alg: 'RSA', prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
rule({
  id: 'pyopenssl-keygen', langs: PY, hints: ['type_rsa', 'type_dsa'], re: pyCall('TYPE_RSA|TYPE_DSA', '\\b(?:\\s*,\\s*(\\d{3,5}))?'),
  emit(m, ctx) {
    const q = pyResolve(m, ctx);
    if (!q || !/^OpenSSL\./.test(q) || !/generate_key\s*\([^)]*$/.test(ctx.text.slice(Math.max(0, m.index - 80), m.index))) return null;
    return m[2] === 'TYPE_DSA' ? { ruleId: 'dsa-keygen', alg: 'DSA' } : { ruleId: 'rsa-keygen', alg: rsaLabel(Number(m[3]) || null), ...rsaUsage(ctx) };
  },
  prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
rule({
  id: 'jwk-keygen', langs: PY, hints: ['jwk.generate', 'generate_key(', 'algorithms.'],
  // jwcrypto JWK.generate(kty="RSA"), authlib JsonWebKey.generate_key("RSA"), python-jose ALGORITHMS.RS256
  re: new RegExp(`\\b(?:JWK\\.generate\\s*\\(\\s*kty\\s*=\\s*|JsonWebKey\\.generate_key\\s*\\(\\s*(?:kty\\s*=\\s*)?)['"](RSA|EC|OKP)['"]|\\bALGORITHMS\\.(${JWT_ALGS})\\b`),
  emit: (m) => ({ ruleId: 'jwt-asymmetric', alg: m[2] ? jwtAlg(m[2]) : { RSA: 'RSA (JWK)', EC: 'ECDSA (JWK)', OKP: 'Ed25519 (JWK)' }[m[1]] }),
  prim: 'signature', threat: 'shor-broken', rec: 'jwt',
});

// ===== Java / Kotlin =====
rule({
  id: 'jca-keypairgen', langs: JVM, hints: ['keypairgenerator'],
  re: /\bKeyPairGenerator\.getInstance\s*\(\s*(?:"(RSA|RSASSA-PSS|ECDSA|ECDH|EC|DSA|DH|DiffieHellman|Ed25519|Ed448|EdDSA|X25519|X448|XDH)"|KeyProperties\.KEY_ALGORITHM_(RSA|EC)\b)/,
  emit(m, ctx) {
    const t = m[1] || m[2];
    const win = ctx.after(600);
    if (t === 'RSA' || t === 'RSASSA-PSS') {
      const bits = num(/\.initialize\s*\(\s*(\d{3,5})/, win) || num(/RSAKeyGenParameterSpec\s*\(\s*(\d{3,5})/, win);
      return { ruleId: 'rsa-keygen', alg: rsaLabel(bits), ...(t === 'RSA' ? rsaUsage(ctx) : { prim: 'signature', rec: 'sig' }) };
    }
    if (/^EC(?:DSA|DH)?$/.test(t)) { // ECDSA and ECDH are BouncyCastle names
      const curve = normCurve((/ECGenParameterSpec\s*\(\s*"([\w-]+)"/.exec(win) || [])[1]);
      const u = t === 'ECDSA' ? { prim: 'signature', hndl: false, rec: 'sig', kind: 'ECDSA' } : t === 'ECDH' ? { prim: 'key-exchange', hndl: true, rec: 'kex', kind: 'ECDH' } : ecUsage(ctx);
      return { ruleId: u.kind === 'ECDH' ? 'ecdh-keygen' : 'ecdsa-keygen', alg: `${u.kind}${curve ? ' ' + curve : ''}`, prim: u.prim, hndl: u.hndl, rec: u.rec };
    }
    if (t === 'DSA') return { ruleId: 'dsa-keygen', alg: 'DSA', prim: 'signature', rec: 'sig' };
    if (t === 'DH' || t === 'DiffieHellman') return { ruleId: 'dh-keygen', alg: 'DH', prim: 'key-exchange', hndl: true, rec: 'kex' };
    if (/^(X25519|X448|XDH)$/.test(t)) return { ruleId: 'ecdh-keygen', alg: t === 'XDH' ? 'X25519 or X448' : t, prim: 'key-exchange', hndl: true, rec: 'kex' };
    return { ruleId: 'eddsa-keygen', alg: t === 'EdDSA' ? 'Ed25519 or Ed448' : t, prim: 'signature', rec: 'sig' };
  },
  threat: 'shor-broken',
});
rule({
  id: 'jca-signature', langs: JVM, hints: ['signature.getinstance'], re: /\bSignature\.getInstance\s*\(\s*"([\w.-]+)"/,
  emit(m) {
    const a = m[1];
    const out = [];
    if (/withRSA|RSASSA-PSS/i.test(a)) out.push({ ruleId: 'rsa-sign', alg: `RSA (${a})` });
    else if (/withECDSA/i.test(a)) out.push({ ruleId: 'ecdsa-sign', alg: `ECDSA (${a})` });
    else if (/withDSA/i.test(a)) out.push({ ruleId: 'dsa-sign', alg: `DSA (${a})` });
    else if (/^(Ed25519|Ed448|EdDSA)$/i.test(a)) out.push({ ruleId: 'eddsa-sign', alg: a });
    if (/^(MD5|MD2|SHA1)with/i.test(a)) out.push({ ruleId: 'weak-hash', alg: /^SHA1/i.test(a) ? 'SHA-1' : a.slice(0, 3).toUpperCase(), prim: 'hash', threat: 'classically-weak', rec: 'hash' });
    return out;
  },
  prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
// Algorithm names kept in constants and passed to getInstance by name. Inline getInstance calls are
// covered above, so the lookbehind skips them to avoid double counting.
rule({
  id: 'jca-constant', langs: JVM, hints: ['withrsa', 'withecdsa', 'withdsa', '"rsa/'],
  re: /(?<!getInstance\s*\(\s*)"(RSA\/(?:ECB|NONE)\/[\w-]+|(?:SHA(?:1|224|256|384|512)|MD5)with(?:RSA|ECDSA|DSA)(?:\/PSS|andMGF1)?)"/i,
  guard: (t) => /\bstatic\s+final\s+String\b|\bconst\s+val\b|\bval\s+\w+\s*=\s*"|\bJcaContentSignerBuilder\b/.test(t),
  emit(m, ctx) {
    if (isNameCheck(ctx, m)) return null;
    const a = m[1];
    if (/^RSA\//.test(a)) return { ruleId: 'rsa-encrypt', alg: /OAEP/i.test(a) ? 'RSA-OAEP' : 'RSA (PKCS#1 v1.5)', prim: 'encryption', hndl: true, rec: 'pke' };
    const out = [];
    if (/withRSA/i.test(a)) out.push({ ruleId: 'rsa-sign', alg: `RSA (${a})` });
    else if (/withECDSA/i.test(a)) out.push({ ruleId: 'ecdsa-sign', alg: `ECDSA (${a})` });
    else out.push({ ruleId: 'dsa-sign', alg: `DSA (${a})` });
    if (/^(MD5|SHA1)with/i.test(a)) out.push({ ruleId: 'weak-hash', alg: /^SHA1/i.test(a) ? 'SHA-1' : 'MD5', prim: 'hash', threat: 'classically-weak', rec: 'hash' });
    return out;
  },
  prim: 'signature', threat: 'shor-broken', rec: 'sig', conf: 'medium',
});
rule({
  id: 'jca-keyagreement', langs: JVM, hints: ['keyagreement.getinstance'], re: /\bKeyAgreement\.getInstance\s*\(\s*"(ECDH|ECDHC|DH|DiffieHellman|X25519|X448|XDH)"/,
  emit: (m) => ({ alg: m[1] === 'DiffieHellman' ? 'DH' : m[1].startsWith('ECDH') ? 'ECDH' : m[1] }),
  prim: 'key-exchange', threat: 'shor-broken', hndl: true, rec: 'kex',
});
rule({
  id: 'jca-cipher', langs: JVM, hints: ['cipher.getinstance'], re: /\bCipher\.getInstance\s*\(\s*"([^"]+)"/,
  emit(m) {
    const t = m[1];
    if (/^RSA/i.test(t)) return { ruleId: 'rsa-encrypt', alg: 'RSA', prim: 'encryption', threat: 'shor-broken', hndl: true, rec: 'pke' };
    if (/^ECIES/i.test(t)) return { ruleId: 'ecdh-keyexchange', alg: 'ECIES (ECDH)', prim: 'key-exchange', threat: 'shor-broken', hndl: true, rec: 'kex' };
    if (/^AES$/i.test(t)) return { ruleId: 'ecb-mode', alg: 'AES-ECB', rec: 'ecb', conf: 'medium' }; // JCA default is ECB
    const c = classifyCipher(t.replace(/\//g, '-'));
    return c ? { ruleId: c.rec === 'ecb' ? 'ecb-mode' : c.rec === 'aes128' ? 'aes-128' : 'weak-cipher', alg: c.alg, threat: c.threat, rec: c.rec } : null;
  },
  prim: 'encryption', threat: 'classically-weak', rec: 'cipher',
});
rule({
  id: 'weak-hash', langs: JVM, hints: ['messagedigest.getinstance', 'digestutils'],
  re: /\b(?:MessageDigest\.getInstance\s*\(\s*"(MD5|MD2|SHA-?1|SHA)"|DigestUtils\.(md5|sha1|sha)(?:Hex|DigestAsHex)?\s*\()/i,
  emit: (m) => ({ alg: /md/i.test(m[1] || m[2]) ? (m[1] || m[2]).toUpperCase() : 'SHA-1' }),
  prim: 'hash', threat: 'classically-weak', rec: 'hash',
});
rule({
  id: 'tls-legacy-protocol', langs: JVM, hints: ['sslcontext.getinstance', 'setenabledprotocols'],
  re: /\b(?:SSLContext\.getInstance\s*\(\s*"(SSL|SSLv3|TLSv1|TLSv1\.1)"|setEnabledProtocols\s*\([^)\n]*"(SSLv3|TLSv1|TLSv1\.1)")/,
  emit: (m) => ({ alg: m[1] || m[2] }),
  prim: 'protocol', threat: 'classically-weak', rec: 'tls-legacy',
});
rule({
  id: 'jca-keyfactory', langs: JVM, hints: ['keyfactory.getinstance'], re: /\bKeyFactory\.getInstance\s*\(\s*"(RSA|EC|DSA|DH)"/,
  emit: (m, ctx) => (m[1] === 'RSA' ? { alg: 'RSA', ...rsaUsage(ctx) } : m[1] === 'DH' ? { alg: 'DH', prim: 'key-exchange', hndl: true, rec: 'kex' } : { alg: m[1] === 'EC' ? 'ECDSA' : 'DSA' }),
  prim: 'signature', threat: 'shor-broken', rec: 'sig', conf: 'medium', fallback: true,
});
rule({
  id: 'bouncycastle-keygen', langs: JVM, hints: ['keypairgenerator('], re: /\bnew\s+(RSA|EC|DSA|DH)KeyPairGenerator\s*\(/,
  emit: (m) => (m[1] === 'DH' ? { alg: 'DH', prim: 'key-exchange', hndl: true, rec: 'kex' } : { alg: m[1] === 'EC' ? 'ECDSA or ECDH' : m[1] }),
  prim: 'signature', threat: 'shor-broken', rec: 'sig',
});

// getInstance(NAME) where NAME is a string constant in the same file: read the constant and apply the
// literal rule. Values that jca-constant already reports at the declaration are skipped.
const JCA_LITERAL_RULES = ['jca-keypairgen', 'jca-signature', 'jca-keyagreement', 'jca-cipher', 'weak-hash', 'tls-legacy-protocol'];
rule({
  id: 'jca-constant-ref', langs: JVM, hints: ['.getinstance'],
  re: /\b(KeyPairGenerator|Signature|KeyAgreement|Cipher|MessageDigest|SSLContext)\.getInstance\s*\(\s*(?:\w+\.)?([A-Za-z_]\w*)\s*[,)]/,
  emit(m, ctx) {
    const decl = new RegExp(`(?:\\bfinal\\s+String|\\bval)\\s+${m[2]}\\s*(?::\\s*String\\s*)?=\\s*"([^"\\n]{1,80})"`).exec(ctx.text);
    if (!decl) return null;
    const jvm = RULES.filter((r) => r.langs === JVM);
    const covered = jvm.find((r) => r.id === 'jca-constant');
    covered.re.lastIndex = 0;
    if (covered.guard(ctx.text) && covered.re.test(`"${decl[1]}"`)) return null;
    const out = [];
    for (const r of jvm.filter((x) => JCA_LITERAL_RULES.includes(x.id))) {
      r.re.lastIndex = 0;
      const lit = r.re.exec(`${m[1]}.getInstance("${decl[1]}"`);
      if (!lit) continue;
      for (const res of [r.emit(lit, ctx)].flat()) if (res) out.push({ ruleId: r.id, alg: r.alg, prim: r.prim, threat: r.threat, hndl: r.hndl, rec: r.rec, ...res });
    }
    return out;
  },
});
// "PBE" is SunJCE's alias for PBEWithMD5AndDES.
rule({
  id: 'weak-cipher', langs: JVM, hints: ['keygenerator.getinstance', 'secretkeyfactory.getinstance', 'cipher.getinstance'],
  re: /\b(?:KeyGenerator|SecretKeyFactory|Cipher)\.getInstance\s*\(\s*"(?:(PBE|PBEWithMD5AndDES)|(PBEWithMD5AndTripleDES|PBEWithSHA1AndDESede)|(PBEWithSHA1AndRC[24]_\d+))"|\b(?:KeyGenerator|SecretKeyFactory)\.getInstance\s*\(\s*"(DES|DESede|TripleDES|RC2|RC4|ARCFOUR|Blowfish)"/i,
  emit(m) {
    if (m[1]) return { alg: 'DES with MD5 (PBE)' };
    if (m[2]) return { alg: '3DES (PBE)' };
    if (m[3]) return { alg: /RC4/i.test(m[3]) ? 'RC4 (PBE)' : 'RC2 (PBE)' };
    return { alg: classifyCipher(m[4]).alg };
  },
  prim: 'encryption', threat: 'classically-weak', rec: 'cipher',
});
rule({
  id: 'weak-hash', langs: JVM, hints: ['mac.getinstance', 'hashing.', 'digestutils.get'],
  re: /\bMac\.getInstance\s*\(\s*"Hmac(MD5|SHA1)"|\bHashing\.(md5|sha1)\s*\(\s*\)|\bDigestUtils\.get(Md5|Sha1)Digest\s*\(/i,
  emit: (m) => ({ alg: /md5/i.test(m[1] || m[2] || m[3]) ? 'MD5' : 'SHA-1' }),
  prim: 'hash', threat: 'classically-weak', rec: 'hash',
});
rule({
  id: 'tls-legacy-protocol', langs: JVM, hints: ['tlsversion.', 'setprotocols'],
  re: /\bTlsVersion\.(SSL_3_0|TLS_1_0|TLS_1_1)\b|\bsetProtocols\s*\([^)\n]{0,300}"(SSLv3|TLSv1|TLSv1\.1)"/,
  emit: (m, ctx) => (m[1] && isNameCheck(ctx, m) ? null : { alg: m[2] || { SSL_3_0: 'SSLv3', TLS_1_0: 'TLSv1', TLS_1_1: 'TLSv1.1' }[m[1]] }),
  prim: 'protocol', threat: 'classically-weak', rec: 'tls-legacy',
});
rule({
  id: 'jwt-asymmetric', langs: JVM, hints: ['jwts.sig', 'jwealgorithm', 'algorithmidentifiers', 'jwsalgorithm.eddsa'],
  re: /\b(?:Jwts\.SIG\.((?:RS|PS|ES)(?:256|384|512)|EdDSA)|JWSAlgorithm\.(EdDSA)|(?:JWEAlgorithm|KeyManagementAlgorithmIdentifiers)\.(RSA_OAEP|RSA1_5|ECDH_ES)\w*|AlgorithmIdentifiers\.(RSA|ECDSA)_\w+)\b/,
  emit(m, ctx) {
    if (isNameCheck(ctx, m)) return null;
    if (m[1] || m[2]) return { alg: jwtAlg(m[1] || m[2]) };
    return m[3] ? joseKeyAlg(m[3]) : { alg: `${m[4]} (JWT)` };
  },
  prim: 'signature', threat: 'shor-broken', rec: 'jwt',
});
function joseKeyAlg(name) {
  return name.startsWith('RSA')
    ? { ruleId: 'rsa-encrypt', alg: 'RSA (JWE)', prim: 'encryption', hndl: true, rec: 'pke' }
    : { ruleId: 'ecdh-keyexchange', alg: 'ECDH (JWE)', prim: 'key-exchange', hndl: true, rec: 'kex' };
}
// BouncyCastle lightweight API.
rule({
  id: 'bouncycastle-lightweight', langs: JVM, hints: ['bouncycastle'],
  re: /\bnew\s+(?:(RSAEngine|RSABlindedEngine)|(RSADigestSigner|PSSSigner)|(ECDSASigner)|(DSASigner)|(Ed25519Signer|Ed25519KeyPairGenerator)|(X25519Agreement|X25519KeyPairGenerator)|(ECDHC?BasicAgreement)|(MD5Digest)|(SHA1Digest)|(DESedeEngine)|(DESEngine)|(RC4Engine))\s*\(/,
  emit(m, ctx) {
    if (m[1]) return { ruleId: 'rsa-encrypt', alg: 'RSA', ...rsaUsage(ctx) };
    if (m[2]) return { ruleId: 'rsa-sign', alg: 'RSA' };
    if (m[3]) return { ruleId: 'ecdsa-sign', alg: 'ECDSA' };
    if (m[4]) return { ruleId: 'dsa-sign', alg: 'DSA' };
    if (m[5]) return { ruleId: 'eddsa-sign', alg: 'Ed25519' };
    if (m[6] || m[7]) return { ruleId: 'ecdh-keyexchange', alg: m[6] ? 'X25519' : 'ECDH', prim: 'key-exchange', hndl: true, rec: 'kex' };
    if (m[8] || m[9]) return { ruleId: 'weak-hash', alg: m[8] ? 'MD5' : 'SHA-1', prim: 'hash', threat: 'classically-weak', rec: 'hash' };
    return { ruleId: 'weak-cipher', alg: m[10] ? '3DES' : m[11] ? 'DES' : 'RC4', prim: 'encryption', threat: 'classically-weak', rec: 'cipher' };
  },
  prim: 'signature', threat: 'shor-broken', rec: 'sig',
});

// ===== Go =====
rule({
  id: 'rsa-keygen', langs: GO, hints: ['rsa.generatekey', 'rsa.generatemultiprimekey'], re: /\brsa\.Generate(?:MultiPrime)?Key\s*\(\s*(?:[^,\n]*,\s*(\d{3,5})\b)?/,
  emit: (m, ctx) => ({ alg: rsaLabel(m[1] ? Number(m[1]) : null), ...rsaUsage(ctx) }),
  prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
rule({
  id: 'rsa-encrypt', langs: GO, hints: ['rsa.encrypt', 'rsa.decrypt', 'rsa.oaepoptions', 'rsa.pkcs1v15decryptoptions'],
  // The options types only count as the argument of crypto.Decrypter's Decrypt.
  re: /\brsa\.(?:(?:Encrypt|Decrypt)OAEP(?:WithOptions)?|EncryptPKCS1v15|DecryptPKCS1v15(?:SessionKey)?)\s*\(|\.Decrypt\s*\([^\n]{0,200}&rsa\.(?:OAEPOptions|PKCS1v15DecryptOptions)\{/,
  alg: 'RSA', prim: 'encryption', threat: 'shor-broken', hndl: true, rec: 'pke',
});
rule({
  id: 'rsa-sign', langs: GO, hints: ['rsa.sign', 'rsa.verify', 'rsa.pssoptions'], re: /\brsa\.(?:Sign|Verify)(?:PKCS1v15|PSS)\s*\(|\.Sign\s*\([^\n]{0,200}&rsa\.PSSOptions\{/,
  alg: 'RSA', prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
rule({
  id: 'ecdsa-keygen', langs: GO, hints: ['ecdsa.generatekey'], re: /\becdsa\.GenerateKey\s*\(\s*(?:elliptic\.(P224|P256|P384|P521)\s*\(\))?/,
  emit: (m) => ({ alg: m[1] ? `ECDSA ${normCurve(m[1])}` : 'ECDSA' }),
  prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
rule({
  id: 'ecdsa-sign', langs: GO, hints: ['ecdsa.sign', 'ecdsa.verify'], re: /\becdsa\.(?:Sign|SignASN1|Verify|VerifyASN1)\s*\(/,
  alg: 'ECDSA', prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
rule({
  id: 'ecdh-keyexchange', langs: GO, hints: ['ecdh.', 'curve25519.'], re: /\b(?:ecdh\.(P256|P384|P521|X25519)\s*\(\s*\)|curve25519\.(?:X25519|ScalarMult|ScalarBaseMult)\s*\()/,
  emit: (m) => ({ alg: m[1] ? (m[1] === 'X25519' ? 'X25519' : `ECDH ${normCurve(m[1])}`) : 'X25519' }),
  prim: 'key-exchange', threat: 'shor-broken', hndl: true, rec: 'kex',
});
rule({
  id: 'eddsa-sign', langs: GO, hints: ['ed25519.'], re: /\bed25519\.(?:GenerateKey|Sign|Verify|VerifyWithOptions|NewKeyFromSeed)\s*\(/,
  alg: 'Ed25519', prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
rule({
  id: 'dsa-sign', langs: GO, hints: ['dsa.'], re: /\bdsa\.(?:GenerateParameters|GenerateKey|Sign|Verify)\s*\(/,
  guard: (t) => /"crypto\/dsa"/.test(t),
  alg: 'DSA', prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
rule({
  id: 'weak-hash', langs: GO, hints: ['md5.', 'sha1.'], re: /\b(md5|sha1)\.(?:(?:New|Sum)\s*\(|New(?=\s*[,)]))/, // also as a value: hmac.New(md5.New, key)
  guard: (t) => /"crypto\/(md5|sha1)"/.test(t),
  emit: (m) => ({ alg: m[1] === 'md5' ? 'MD5' : 'SHA-1' }),
  prim: 'hash', threat: 'classically-weak', rec: 'hash',
});
rule({
  id: 'weak-cipher', langs: GO, hints: ['des.new', 'rc4.newcipher'], re: /\b(?:des\.(NewCipher|NewTripleDESCipher)|rc4\.(NewCipher))\s*\(/,
  emit: (m) => ({ alg: m[2] ? 'RC4' : m[1] === 'NewTripleDESCipher' ? '3DES' : 'DES' }),
  prim: 'encryption', threat: 'classically-weak', rec: 'cipher',
});
rule({
  id: 'tls-legacy-protocol', langs: GO, hints: ['minversion'], re: /\bMinVersion\s*[:=]\s*tls\.(VersionSSL30|VersionTLS10|VersionTLS11)\b/,
  emit: (m) => ({ alg: { VersionSSL30: 'SSLv3', VersionTLS10: 'TLSv1', VersionTLS11: 'TLSv1.1' }[m[1]] }),
  prim: 'protocol', threat: 'classically-weak', rec: 'tls-legacy',
});
rule({
  id: 'tls-classical-kex', langs: GO, hints: ['curvepreferences'], re: /\bCurvePreferences\s*[:=]\s*\[\]tls\.CurveID\s*\{([^}]*)\}/,
  emit: (m) => curveListResult(m[1].replace(/tls\./g, '')),
  prim: 'key-exchange', threat: 'shor-broken', hndl: true, rec: 'tls',
});
rule({
  id: 'tls-classical-suites', langs: GO, hints: ['ciphersuites'], re: /\bCipherSuites\s*[:=]\s*\[\]uint16\s*\{([^}]*)\}/,
  emit(m) {
    const suites = m[1].match(/TLS_(?:ECDHE|DHE)_\w+/g) || [];
    if (!suites.length) return null;
    const aes128 = suites.some((x) => /AES_128/.test(x));
    return { alg: `ECDHE suites (TLS 1.2)${aes128 ? ', AES-128' : ''}` };
  },
  prim: 'protocol', threat: 'shor-broken', hndl: true, rec: 'tls', maxSeverity: 'high',
});
rule({
  id: 'tls-static-rsa-kex', langs: [...CS, ...PY, ...JS, ...CONF], hints: ['tls_rsa_with_'], re: /\b(?:tls\.)?TLS_RSA_WITH_\w+/,
  alg: 'RSA key transport', prim: 'key-exchange', threat: 'shor-broken', hndl: true, rec: 'tls-static-rsa',
});
rule({
  // Only an import spec: the path alone on its line, with an optional alias. The same string in a
  // table or a call is just a name.
  id: 'go-crypto-import', langs: GO, hints: ['"crypto/'],
  re: /^[ \t]*(?:import[ \t]*\(?[ \t]*)?(?:(?!return\b|case\b)[A-Za-z_.]\w*[ \t]+)?"crypto\/(rsa|ecdsa|ecdh|ed25519|dsa|elliptic)"[ \t]*(?:[;)][^\n]*|\/\/[^\n]*|\r)?$/m,
  emit(m) {
    const k = m[1];
    if (k === 'ecdh') return { ruleId: 'ecdh-keyexchange', alg: 'ECDH', prim: 'key-exchange', hndl: true, rec: 'kex' };
    return { alg: { rsa: 'RSA', ecdsa: 'ECDSA', ed25519: 'Ed25519', dsa: 'DSA', elliptic: 'ECDSA or ECDH' }[k] };
  },
  prim: 'signature', threat: 'shor-broken', rec: 'sig', conf: 'medium', fallback: true,
});

rule({
  id: 'tls-static-rsa-kex', langs: [...GO, ...JVM], hints: ['_rsa_with_'], re: /"(?:TLS|SSL)_RSA_WITH_\w+"|\b(?:(?:tls|CipherSuite)\.)?TLS_RSA_WITH_\w+/,
  emit: (m, ctx) => (configuresSuite(m, ctx) ? {} : null),
  alg: 'RSA key transport', prim: 'key-exchange', threat: 'shor-broken', hndl: true, rec: 'tls-static-rsa',
});
rule({
  id: 'go-ecdh-method', langs: GO, hints: ['.ecdh('], re: /\.ECDH\s*\(\s*[\w&*]/, // without an argument it converts an ECDSA key
  guard: (t) => /"crypto\/ecdh"/.test(t),
  emit: () => ({ ruleId: 'ecdh-keyexchange' }),
  alg: 'ECDH', prim: 'key-exchange', threat: 'shor-broken', hndl: true, rec: 'kex',
});
rule({
  id: 'ecdh-keyexchange', langs: GO, hints: ['x/crypto/nacl/box'], re: /\bbox\.(?:GenerateKey|Seal|SealAnonymous|Open|OpenAnonymous|Precompute)\s*\(/,
  alg: 'X25519', prim: 'key-exchange', threat: 'shor-broken', hndl: true, rec: 'kex',
});
// These functions only handle one algorithm, unlike ParsePKCS8PrivateKey or ParsePKIXPublicKey.
rule({
  id: 'x509-key-parse', langs: GO, hints: ['x509.parsepkcs1', 'x509.parseec'], re: /\bx509\.Parse(PKCS1PrivateKey|PKCS1PublicKey|ECPrivateKey)\s*\(/,
  emit(m, ctx) {
    if (m[1] !== 'ECPrivateKey') return { alg: 'RSA', ...rsaUsage(ctx) };
    const u = ecUsage(ctx);
    return { alg: u.kind, prim: u.prim, hndl: u.hndl, rec: u.rec };
  },
  prim: 'signature', threat: 'shor-broken', rec: 'sig', conf: 'medium',
});
rule({
  id: 'x509-signature-algorithm', langs: GO, hints: ['signaturealgorithm'],
  re: /\bSignatureAlgorithm\s*[:=]\s*x509\.(MD5WithRSA|SHA(?:1|256|384|512)WithRSA(?:PSS)?|(?:EC)?DSAWithSHA(?:1|256|384|512)|PureEd25519)\b/,
  emit(m) {
    const a = m[1];
    const out = [/RSA/.test(a) ? { ruleId: 'rsa-sign', alg: `RSA (${a})` } : /^EC/.test(a) ? { ruleId: 'ecdsa-sign', alg: `ECDSA (${a})` } : /^DSA/.test(a) ? { ruleId: 'dsa-sign', alg: `DSA (${a})` } : { ruleId: 'eddsa-sign', alg: 'Ed25519' }];
    if (/^MD5|^SHA1W|SHA1$/.test(a)) out.push({ ruleId: 'weak-hash', alg: /^MD5/.test(a) ? 'MD5' : 'SHA-1', prim: 'hash', threat: 'classically-weak', rec: 'hash' });
    return out;
  },
  prim: 'signature', threat: 'shor-broken', rec: 'cert',
});
rule({
  id: 'weak-hash', langs: GO, hints: ['crypto.md5', 'crypto.sha1', 'x/crypto/md4'], re: /\bcrypto\.(MD5|SHA1)\.New\s*\(|(?:Sign|Verify)\w{0,40}\s*\([^\n]{0,200}\bcrypto\.(MD5|SHA1)\s*[,)]|\b(md4)\.New\b/,
  emit: (m) => ({ alg: m[3] ? 'MD4' : (m[1] || m[2]) === 'MD5' ? 'MD5' : 'SHA-1' }),
  prim: 'hash', threat: 'classically-weak', rec: 'hash',
});
rule({
  id: 'jwt-asymmetric', langs: GO, hints: ['go-jose', 'lestrrat-go/jwx', 'square/go-jose'],
  re: /\b(?:jose|jwa)\.(?:((?:RS|PS|ES)(?:256|384|512)|EdDSA)|(RSA_OAEP|RSA1_5|ECDH_ES)\w*)\b/,
  emit: (m, ctx) => (isNameCheck(ctx, m) ? null : m[1] ? { alg: jwtAlg(m[1]) } : joseKeyAlg(m[2])),
  prim: 'signature', threat: 'shor-broken', rec: 'jwt',
});

// ===== C# / .NET =====
rule({
  id: 'rsa-keygen', langs: CS, hints: ['rsacryptoserviceprovider', 'rsa.create', 'rsacng', 'rsaopenssl'],
  re: /\b(?:new\s+RSACryptoServiceProvider\s*\(\s*(\d{3,5})?|RSA\.Create\s*\(\s*(\d{3,5})?|new\s+RSACng\s*\(\s*(\d{3,5})?|new\s+RSAOpenSsl\s*\(\s*(\d{3,5})?)/,
  emit: (m, ctx) => ({ alg: rsaLabel(Number(m[1] || m[2] || m[3] || m[4]) || num(/KeySize\s*=\s*(\d{3,5})/, ctx.after(300))), ...rsaUsage(ctx) }),
  prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
rule({
  id: 'ecdsa-keygen', langs: CS, hints: ['ecdsa'], re: /\b(?:ECDsa(?:Cng|OpenSsl)?\.Create|new\s+ECDsa(?:Cng|OpenSsl))\s*\(\s*(?:ECCurve\.NamedCurves\.(nistP256|nistP384|nistP521|brainpoolP256r1))?/,
  emit: (m) => ({ alg: `ECDSA${m[1] ? ' ' + normCurve(m[1]) : ''}` }),
  prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
rule({
  id: 'ecdh-keyexchange', langs: CS, hints: ['ecdiffiehellman'], re: /\b(?:ECDiffieHellman(?:Cng|OpenSsl)?\.Create|new\s+ECDiffieHellman(?:Cng|OpenSsl))\s*\(\s*(?:ECCurve\.NamedCurves\.(nistP256|nistP384|nistP521))?/,
  emit: (m) => ({ alg: `ECDH${m[1] ? ' ' + normCurve(m[1]) : ''}` }),
  prim: 'key-exchange', threat: 'shor-broken', hndl: true, rec: 'kex',
});
rule({
  id: 'dsa-sign', langs: CS, hints: ['dsa.create', 'dsacryptoserviceprovider'], re: /\b(?:DSA\.Create\s*\(|new\s+DSACryptoServiceProvider\b)/,
  alg: 'DSA', prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
rule({
  id: 'weak-hash', langs: CS, hints: ['md5', 'sha1'], re: /\b(?:(MD5|SHA1)\.(?:Create|HashData)\s*\(|new\s+(MD5CryptoServiceProvider|SHA1Managed|SHA1CryptoServiceProvider|SHA1Cng|MD5Cng)\b)/,
  emit: (m) => ({ alg: /MD5/.test(m[1] || m[2]) ? 'MD5' : 'SHA-1' }),
  prim: 'hash', threat: 'classically-weak', rec: 'hash',
});
rule({
  id: 'weak-cipher', langs: CS, hints: ['tripledes', 'des', 'rc2'], re: /\b(?:(TripleDES|DES|RC2)\.Create\s*\(|new\s+(TripleDES|DES|RC2)CryptoServiceProvider\b)/,
  emit: (m) => ({ alg: { TripleDES: '3DES', DES: 'DES', RC2: 'RC2' }[m[1] || m[2]] }),
  prim: 'encryption', threat: 'classically-weak', rec: 'cipher',
});
rule({
  id: 'ecb-mode', langs: CS, hints: ['ciphermode.ecb'], re: /\bCipherMode\.ECB\b/,
  alg: 'ECB mode', prim: 'encryption', threat: 'classically-weak', rec: 'ecb',
});
rule({
  id: 'tls-legacy-protocol', langs: CS, hints: ['sslprotocols.', 'securityprotocoltype.'], re: /\b(?:SslProtocols|SecurityProtocolType)\.(Ssl2|Ssl3|Tls|Tls11)\b/,
  emit: (m) => ({ alg: { Ssl2: 'SSLv2', Ssl3: 'SSLv3', Tls: 'TLSv1', Tls11: 'TLSv1.1' }[m[1]] }),
  prim: 'protocol', threat: 'classically-weak', rec: 'tls-legacy',
});

// ===== Ruby =====
rule({
  id: 'ruby-pkey', langs: RB, hints: ['pkey::'], re: /\b(?:OpenSSL::)?PKey::(RSA|EC|DSA|DH)\.(?:new|generate)\s*\(?\s*(?:(\d{3,5})|['"]([\w-]+)['"])?/,
  emit(m, ctx) {
    if (m[1] === 'RSA') return { ruleId: 'rsa-keygen', alg: rsaLabel(m[2] ? Number(m[2]) : null), ...rsaUsage(ctx) };
    if (m[1] === 'EC') {
      const u = ecUsage(ctx);
      return { ruleId: u.kind === 'ECDH' ? 'ecdh-keygen' : 'ecdsa-keygen', alg: `${u.kind}${m[3] ? ' ' + normCurve(m[3]) : ''}`, prim: u.prim, hndl: u.hndl, rec: u.rec };
    }
    if (m[1] === 'DH') return { ruleId: 'dh-keygen', alg: m[2] ? `DH-${m[2]}` : 'DH', prim: 'key-exchange', hndl: true, rec: 'kex' };
    return { ruleId: 'dsa-keygen', alg: 'DSA' };
  },
  prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
rule({
  id: 'weak-hash', langs: RB, hints: ['digest::md5', 'digest::sha1', 'openssl::digest', 'openssl::hmac'], re: /\b(?:(?:OpenSSL::)?Digest::(MD5|SHA1)\b|OpenSSL::(?:Digest\.new|HMAC\.(?:hex|base64)?digest)\s*\(\s*['"](md5|sha-?1)['"])/i,
  emit: (m) => ({ alg: /md5/i.test(m[1] || m[2]) ? 'MD5' : 'SHA-1' }),
  prim: 'hash', threat: 'classically-weak', rec: 'hash',
});

rule({
  id: 'ruby-pkey-generate', langs: RB, hints: ['pkey.generate_key', 'ed25519::'],
  re: /\bPKey\.generate_key\s*\(\s*['"](RSA|ED25519|X25519)['"]|\bEd25519::(?:SigningKey|VerifyKey)\.(?:generate|new)\b/i,
  emit(m, ctx) {
    const t = (m[1] || 'ED25519').toUpperCase();
    if (t === 'RSA') return { ruleId: 'rsa-keygen', alg: 'RSA', ...rsaUsage(ctx) };
    if (t === 'X25519') return { ruleId: 'ecdh-keygen', alg: 'X25519', prim: 'key-exchange', hndl: true, rec: 'kex' };
    return { ruleId: 'eddsa-keygen', alg: 'Ed25519' };
  },
  prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
// Instance methods that exist only on one OpenSSL::PKey class.
rule({
  id: 'ruby-pkey-method', langs: RB, hints: ['public_encrypt', 'private_decrypt', 'dsa_sign_asn1', 'dsa_verify_asn1', 'dh_compute_key', 'sign_pss', 'verify_pss'],
  re: /\.(public_encrypt|private_decrypt|dsa_sign_asn1|dsa_verify_asn1|dh_compute_key|sign_pss|verify_pss)\b/,
  guard: (t) => /openssl|PKey/i.test(t),
  emit(m) {
    if (/crypt$/.test(m[1])) return { ruleId: 'rsa-encrypt', alg: 'RSA', prim: 'encryption', hndl: true, rec: 'pke' };
    if (m[1].startsWith('dsa')) return { ruleId: 'ecdsa-sign', alg: 'ECDSA' };
    if (m[1].startsWith('dh')) return { ruleId: 'ecdh-keyexchange', alg: 'ECDH', prim: 'key-exchange', hndl: true, rec: 'kex' };
    return { ruleId: 'rsa-sign', alg: 'RSA' };
  },
  prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
// The shared symmetric-cipher rule needs a parenthesis; Ruby calls often leave it out.
rule({
  id: 'weak-cipher', langs: RB, hints: ['openssl::cipher'], re: /\bOpenSSL::Cipher(?:::Cipher\.new[ \t]*\(?|\.new[ \t]+)[ \t]*['"]([\w-]+)['"]/,
  emit(m) {
    const c = classifyCipher(m[1]);
    return c ? { alg: c.alg, threat: c.threat, rec: c.rec, ruleId: c.rec === 'ecb' ? 'ecb-mode' : c.rec === 'aes128' ? 'aes-128' : 'weak-cipher' } : null;
  },
  prim: 'encryption', threat: 'classically-weak', rec: 'cipher',
});
rule({
  id: 'tls-cipher-list', langs: RB, hints: ['ciphers'], re: /\bciphers\s*[:=]\s*(?:%w[([{]([^)\]}]{1,2000})|\[([^\]]{1,2000})\]|['"]([^'"\n]+)['"])/,
  emit: (m) => analyzeCipherList(m[1] || m[2] || m[3]),
  prim: 'protocol', threat: 'classically-weak', rec: 'cipher',
});
rule({
  id: 'tls-legacy-protocol', langs: RB, hints: ['ssl_version', 'min_version', 'sslcontext.new'],
  re: /\b(?:ssl_version(?:\s*[:=]|\s*\(|[ \t])|SSLContext\.new\s*\()\s*:(SSLv3|TLSv1|TLSv1_1)(?:_client|_server)?\b|\bmin_version\s*[:=]\s*(?::|OpenSSL::SSL::)(SSL3|TLS1|TLS1_1)(?:_VERSION)?\b/,
  emit: (m) => ({ alg: { SSLv3: 'SSLv3', TLSv1: 'TLSv1', TLSv1_1: 'TLSv1.1', SSL3: 'SSLv3', TLS1: 'TLSv1', TLS1_1: 'TLSv1.1' }[m[1] || m[2]] }),
  prim: 'protocol', threat: 'classically-weak', rec: 'tls-legacy',
});

// ===== PHP =====
rule({
  id: 'php-pkey-new', langs: PHP, hints: ['openssl_pkey_new'], re: /\bopenssl_pkey_new\s*\(/,
  emit(m, ctx) {
    const win = ctx.after(400);
    const t = (/OPENSSL_KEYTYPE_(RSA|EC|DSA|DH)/.exec(win) || [])[1] || 'RSA';
    if (t === 'RSA') return { ruleId: 'rsa-keygen', alg: rsaLabel(num(/private_key_bits['"]?\s*=>\s*(\d{3,5})/, win)), ...rsaUsage(ctx) };
    if (t === 'EC') return { ruleId: 'ecdsa-keygen', alg: `ECDSA${(/curve_name['"]?\s*=>\s*['"]([\w-]+)/.exec(win) || [])[1] ? ' ' + normCurve(/curve_name['"]?\s*=>\s*['"]([\w-]+)/.exec(win)[1]) : ''}` };
    if (t === 'DH') return { ruleId: 'dh-keygen', alg: 'DH', prim: 'key-exchange', hndl: true, rec: 'kex' };
    return { ruleId: 'dsa-keygen', alg: 'DSA' };
  },
  prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
rule({
  id: 'rsa-encrypt', langs: PHP, hints: ['openssl_public_encrypt', 'openssl_private_decrypt'], re: /\bopenssl_(?:public_encrypt|private_decrypt|seal|open)\s*\(/,
  alg: 'RSA', prim: 'encryption', threat: 'shor-broken', hndl: true, rec: 'pke',
});
rule({
  id: 'rsa-sign', langs: PHP, hints: ['openssl_sign', 'openssl_verify'], re: /\bopenssl_(?:sign|verify)\s*\(/,
  alg: 'RSA or ECDSA (key-dependent)', prim: 'signature', threat: 'shor-broken', rec: 'sig', conf: 'medium',
});
rule({
  id: 'rsa-keygen', langs: PHP, hints: ['crypt_rsa', 'crypt\\rsa', 'rsa::createkey'], re: /\b(?:new\s+Crypt_RSA\b|RSA::createKey\s*\(\s*(\d{3,5})?)/,
  emit: (m, ctx) => ({ alg: rsaLabel(m[1] ? Number(m[1]) : null), ...rsaUsage(ctx) }),
  prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
rule({
  id: 'weak-hash', langs: PHP, hints: ['md5', 'sha1'], re: /(?<![\w$>:]|function\s+)(?:(md5|sha1)(?:_file)?\s*\(|hash(?:_hmac|_file|_init|_pbkdf2)?\s*\(\s*['"](md5|sha1)['"])/,
  emit: (m) => ({ alg: (m[1] || m[2]) === 'md5' ? 'MD5' : 'SHA-1' }),
  prim: 'hash', threat: 'classically-weak', rec: 'hash', conf: 'medium',
});

rule({
  id: 'weak-hash', langs: PHP, hints: ['openssl_algo_'], re: /\bOPENSSL_ALGO_(MD4|MD5|SHA1)\b/,
  emit: (m, ctx) => (isNameCheck(ctx, m) ? null : { alg: m[1] === 'SHA1' ? 'SHA-1' : m[1] }),
  prim: 'hash', threat: 'classically-weak', rec: 'hash',
});
rule({
  id: 'php-openssl-legacy-api', langs: PHP, hints: ['openssl_private_encrypt', 'openssl_public_decrypt', 'openssl_dh_compute_key', 'openssl_pkey_derive'],
  re: /\bopenssl_(?:(private_encrypt|public_decrypt)|(dh_compute_key)|pkey_derive)\s*\(/,
  emit: (m) => (m[1] ? { ruleId: 'rsa-sign', alg: 'RSA' } : { ruleId: 'ecdh-keyexchange', alg: m[2] ? 'DH' : 'ECDH or DH', prim: 'key-exchange', hndl: true, rec: 'kex' }),
  prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
rule({
  id: 'php-sodium', langs: PHP, hints: ['sodium_crypto_'], re: /\bsodium_crypto_(?:(sign)(?:_keypair|_seed_keypair|_detached|_verify_detached|_open)?|(?:box(?:_keypair|_seal|_seal_open|_open)?|kx_\w*(?:keypair|session_keys)|scalarmult(?:_base)?))\s*\(/,
  emit: (m) => (m[1] ? { ruleId: 'eddsa-sign', alg: 'Ed25519', prim: 'signature', rec: 'sig' } : { ruleId: 'ecdh-keyexchange', alg: 'X25519', prim: 'key-exchange', hndl: true, rec: 'kex' }),
  threat: 'shor-broken',
});
rule({
  id: 'php-phpseclib', langs: PHP, hints: ['phpseclib'], re: /\b(?:(new\s+RSA\s*\(|RSA::load(?:Private|Public)?(?:Key)?\s*\()|EC::(?:createKey|load\w*)\s*\(\s*(?:['"](\w+)['"])?)/,
  emit(m, ctx) {
    if (m[1]) return { ruleId: 'rsa-keygen', alg: 'RSA', ...rsaUsage(ctx) };
    if (/^ed25519$/i.test(m[2] || '')) return { ruleId: 'eddsa-keygen', alg: 'Ed25519' };
    return { ruleId: 'ecdsa-keygen', alg: `ECDSA${m[2] ? ' ' + normCurve(m[2]) : ''}` };
  },
  prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
rule({
  id: 'jwt-asymmetric', langs: PHP, hints: ['firebase\\jwt'], re: new RegExp(`\\bnew\\s+Key\\s*\\([^\\n]{0,200}?,\\s*['"](${JWT_ALGS})['"]`),
  emit: (m) => ({ alg: jwtAlg(m[1]) }),
  prim: 'signature', threat: 'shor-broken', rec: 'jwt',
});
rule({
  id: 'tls-legacy-protocol', langs: PHP, hints: ['curl_sslversion_', 'stream_crypto_method_'],
  re: /\b(?:CURL_SSLVERSION_(SSLv3|TLSv1_0|TLSv1_1)|STREAM_CRYPTO_METHOD_(SSLv3|TLSv1_0|TLSv1_1)_(?:CLIENT|SERVER))\b/,
  emit: (m) => ({ alg: { SSLv3: 'SSLv3', TLSv1_0: 'TLSv1', TLSv1_1: 'TLSv1.1' }[m[1] || m[2]] }),
  prim: 'protocol', threat: 'classically-weak', rec: 'tls-legacy',
});

// ===== Rust =====
rule({
  id: 'rsa-keygen', langs: RUST, hints: ['rsaprivatekey::new'], re: /\bRsaPrivateKey::new\s*\([^,\n]*,\s*(\d{3,5})?/,
  emit: (m, ctx) => ({ alg: rsaLabel(m[1] ? Number(m[1]) : null), ...rsaUsage(ctx) }),
  prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
rule({
  id: 'rsa-encrypt', langs: RUST, hints: ['oaep::new', 'pkcs1v15encrypt'], re: /\b(?:Oaep::new(?:::<\w+>)?\s*\(|Pkcs1v15Encrypt\b)/,
  alg: 'RSA', prim: 'encryption', threat: 'shor-broken', hndl: true, rec: 'pke',
});
rule({
  id: 'rust-curves', langs: RUST, hints: ['p256::', 'p384::', 'p521::', 'k256::', 'x25519_dalek', 'ed25519_dalek', 'signature::', 'agreement::'],
  re: /\b(?:(p256|p384|p521|k256)::(ecdsa|ecdh)\b|(x25519_dalek|ed25519_dalek)\b|(?:signature|agreement)::(RSA_PKCS1_\w+|RSA_PSS_\w+|ECDSA_P(?:256|384)_\w+|ED25519|X25519|ECDH_P(?:256|384))\b)/,
  emit(m) {
    if (m[1]) {
      const c = m[1] === 'k256' ? 'secp256k1' : normCurve(m[1]);
      return m[2] === 'ecdh' ? { ruleId: 'ecdh-keyexchange', alg: `ECDH ${c}`, prim: 'key-exchange', hndl: true, rec: 'kex' } : { ruleId: 'ecdsa-sign', alg: `ECDSA ${c}` };
    }
    if (m[3]) return m[3].startsWith('x') ? { ruleId: 'ecdh-keyexchange', alg: 'X25519', prim: 'key-exchange', hndl: true, rec: 'kex' } : { ruleId: 'eddsa-sign', alg: 'Ed25519' };
    const r = m[4];
    if (r.startsWith('RSA')) return { ruleId: 'rsa-sign', alg: 'RSA' };
    if (r.startsWith('ECDSA')) return { ruleId: 'ecdsa-sign', alg: `ECDSA P-${r.slice(7, 10)}` };
    if (r === 'ED25519') return { ruleId: 'eddsa-sign', alg: 'Ed25519' };
    return { ruleId: 'ecdh-keyexchange', alg: r === 'X25519' ? 'X25519' : `ECDH P-${r.slice(6)}`, prim: 'key-exchange', hndl: true, rec: 'kex' };
  },
  prim: 'signature', threat: 'shor-broken', rec: 'sig',
});

// ===== C / C++ (OpenSSL API) =====
rule({
  id: 'openssl-c-keygen', langs: C, hints: ['rsa_generate_key', 'ec_key_new_by_curve_name', 'dh_new', 'dh_generate_parameters', 'dsa_generate_parameters', 'evp_pkey_q_keygen', 'evp_pkey_ctx_new_from_name', 'evp_pkey_ctx_new_id'],
  re: /\b(?:(RSA_generate_key(?:_ex)?)\s*\(|EC_KEY_new_by_curve_name\s*\(\s*(NID_\w+)|(DH_new|DH_generate_parameters(?:_ex)?)\s*\(|(DSA_generate_parameters(?:_ex)?)\s*\(|(?:EVP_PKEY_Q_keygen|EVP_PKEY_CTX_new_from_name)\s*\([^"\n]*"(RSA|EC|X25519|ED25519|DH|DSA|RSA-PSS)"|EVP_PKEY_CTX_new_id\s*\(\s*EVP_PKEY_(RSA|EC|X25519|ED25519|DH|DSA)\b)/,
  emit(m, ctx) {
    if (m[1]) return { ruleId: 'rsa-keygen', alg: rsaLabel(num(/(\d{4})/, ctx.after(80))), ...rsaUsage(ctx) };
    if (m[2]) {
      const c = normCurve(m[2].replace(/^NID_(X9_62_)?/, ''));
      const u = ecUsage(ctx);
      return { ruleId: u.kind === 'ECDH' ? 'ecdh-keygen' : 'ecdsa-keygen', alg: `${u.kind} ${c}`, prim: u.prim, hndl: u.hndl, rec: u.rec };
    }
    if (m[3]) return { ruleId: 'dh-keygen', alg: 'DH', prim: 'key-exchange', hndl: true, rec: 'kex' };
    if (m[4]) return { ruleId: 'dsa-keygen', alg: 'DSA' };
    const t = (m[5] || m[6]).toUpperCase();
    if (t === 'RSA' || t === 'RSA-PSS') return { ruleId: 'rsa-keygen', alg: rsaLabel(num(/"RSA(?:-PSS)?"\s*,\s*(?:\(size_t\)\s*)?(\d{4})/, ctx.after(80))), ...rsaUsage(ctx) };
    if (t === 'EC') { const u = ecUsage(ctx); return { ruleId: 'ecdsa-keygen', alg: u.kind, prim: u.prim, hndl: u.hndl, rec: u.rec }; }
    if (t === 'X25519') return { ruleId: 'ecdh-keygen', alg: 'X25519', prim: 'key-exchange', hndl: true, rec: 'kex' };
    if (t === 'DH') return { ruleId: 'dh-keygen', alg: 'DH', prim: 'key-exchange', hndl: true, rec: 'kex' };
    if (t === 'DSA') return { ruleId: 'dsa-keygen', alg: 'DSA' };
    return { ruleId: 'eddsa-keygen', alg: 'Ed25519' };
  },
  prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
rule({
  id: 'rsa-encrypt', langs: C, hints: ['rsa_public_encrypt', 'rsa_private_decrypt'], re: /\bRSA_(?:public_encrypt|private_decrypt)\s*\(/,
  alg: 'RSA', prim: 'encryption', threat: 'shor-broken', hndl: true, rec: 'pke',
});
rule({
  id: 'ecdsa-sign', langs: C, hints: ['ecdsa_'], re: /\bECDSA_(?:do_)?(?:sign|verify)\s*\(/,
  alg: 'ECDSA', prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
rule({
  id: 'weak-hash', langs: C, hints: ['evp_md5', 'evp_sha1', 'md5_init', 'sha1_init'], re: /\b(?:EVP_(md5|sha1)\s*\(\s*\)|(MD5|SHA1)_Init\s*\()/,
  emit: (m) => ({ alg: /md5/i.test(m[1] || m[2]) ? 'MD5' : 'SHA-1' }),
  prim: 'hash', threat: 'classically-weak', rec: 'hash',
});
rule({
  id: 'weak-cipher', langs: C, hints: ['evp_des', 'evp_rc4', 'evp_rc2', 'evp_bf', 'evp_aes_'], re: /\bEVP_(des_\w+|rc4\w*|rc2_\w+|bf_\w+|aes_(?:128|192|256)_ecb|aes_128_\w+)\s*\(\s*\)/,
  emit(m) {
    const c = classifyCipher(m[1].replace(/_/g, '-'));
    return c ? { ruleId: c.rec === 'ecb' ? 'ecb-mode' : c.rec === 'aes128' ? 'aes-128' : 'weak-cipher', alg: c.alg, threat: c.threat, rec: c.rec } : null;
  },
  prim: 'encryption', threat: 'classically-weak', rec: 'cipher',
});
rule({
  id: 'tls-legacy-protocol', langs: C, hints: ['_method', 'tls1_version', 'ssl3_version'], re: /\b(?:(SSLv3_method|TLSv1_method|TLSv1_1_method|SSLv23_method)\s*\(|SSL_CTX_set_min_proto_version\s*\([^,\n]+,\s*(SSL3_VERSION|TLS1_VERSION|TLS1_1_VERSION))/,
  emit: (m) => ({ alg: { SSLv3_method: 'SSLv3', TLSv1_method: 'TLSv1', TLSv1_1_method: 'TLSv1.1', SSLv23_method: 'SSLv3+', SSL3_VERSION: 'SSLv3', TLS1_VERSION: 'TLSv1', TLS1_1_VERSION: 'TLSv1.1' }[m[1] || m[2]] }),
  prim: 'protocol', threat: 'classically-weak', rec: 'tls-legacy',
});
rule({
  id: 'tls-classical-kex', langs: C, hints: ['_groups_list', '_curves_list'], re: /\bSSL(?:_CTX)?_set1_(?:groups|curves)_list\s*\(\s*[^,\n]+,\s*"([^"]+)"/,
  emit: (m) => curveListResult(m[1]),
  prim: 'key-exchange', threat: 'shor-broken', hndl: true, rec: 'tls',
});

// ===== Swift (Security / CryptoKit) =====
rule({
  id: 'swift-keys', langs: SWIFT, hints: ['ksecattrkeytype', '.signing', '.keyagreement'],
  re: /\b(?:kSecAttrKeyType(RSA|ECSECPrimeRandom|EC)\b|(P256|P384|P521|Curve25519)\.(Signing|KeyAgreement)\b)/,
  emit(m, ctx) {
    if (m[1] === 'RSA') return { ruleId: 'rsa-keygen', alg: rsaLabel(num(/kSecAttrKeySizeInBits[^\d\n]{0,20}(\d{3,5})/, ctx.text)), ...rsaUsage(ctx) };
    if (m[1]) return { ruleId: 'ecdsa-keygen', alg: 'ECDSA P-256 (Secure Enclave or software)', conf: 'medium' };
    const c = m[2] === 'Curve25519' ? (m[3] === 'Signing' ? 'Ed25519' : 'X25519') : normCurve(m[2]);
    return m[3] === 'Signing' ? { ruleId: 'ecdsa-sign', alg: c === 'Ed25519' ? c : `ECDSA ${c}` } : { ruleId: 'ecdh-keyexchange', alg: c === 'X25519' ? c : `ECDH ${c}`, prim: 'key-exchange', hndl: true, rec: 'kex' };
  },
  prim: 'signature', threat: 'shor-broken', rec: 'sig',
});
rule({
  id: 'weak-hash', langs: SWIFT, hints: ['insecure.', 'cc_md5', 'cc_sha1'], re: /\b(?:Insecure\.(MD5|SHA1)\b|CC_(MD5|SHA1)\s*\()/,
  emit: (m) => ({ alg: (m[1] || m[2]) === 'MD5' ? 'MD5' : 'SHA-1' }),
  prim: 'hash', threat: 'classically-weak', rec: 'hash',
});

// ===== Shell / Dockerfile / CI: openssl and ssh-keygen invocations =====
const SHELLISH = [...SHELL, 'yaml', 'json'];
rule({
  id: 'openssl-cli-keygen', langs: SHELLISH, hints: ['openssl'],
  re: /\bopenssl\s+(?:genrsa\b[^\n|;&]*?(?:\s(\d{3,5}))?(?=\s*(?:$|[|;&\n]))|req\b[^\n]*?-newkey\s+(rsa|ec|ed25519|dsa)(?::(\d{3,5}))?|ecparam\b[^\n]*?-name\s+([\w-]+)|genpkey\b[^\n]*?-algorithm\s+([\w-]+)(?:[^\n]*?rsa_keygen_bits:(\d+))?|dhparam\b[^\n]*?(\d{3,5})?(?=\s*(?:$|[|;&\n])))/m,
  emit(m) {
    if (m[0].includes('genrsa')) return { ruleId: 'rsa-keygen', alg: rsaLabel(m[1] ? Number(m[1]) : null) };
    if (m[2]) return m[2] === 'rsa' ? { ruleId: 'rsa-keygen', alg: rsaLabel(m[3] ? Number(m[3]) : null) } : m[2] === 'dsa' ? { ruleId: 'dsa-keygen', alg: 'DSA' } : m[2] === 'ec' ? { ruleId: 'ecdsa-keygen', alg: 'ECDSA' } : { ruleId: 'eddsa-keygen', alg: 'Ed25519' };
    if (m[4]) return { ruleId: 'ecdsa-keygen', alg: `EC ${normCurve(m[4])}` };
    if (m[5]) {
      const a = m[5].toUpperCase();
      if (/^(ML-|SLH-)/.test(a)) return null; // PQ, reported as signal
      if (a === 'RSA' || a === 'RSA-PSS') return { ruleId: 'rsa-keygen', alg: rsaLabel(m[6] ? Number(m[6]) : null) };
      if (a === 'X25519' || a === 'X448') return { ruleId: 'ecdh-keygen', alg: a === 'X25519' ? 'X25519' : 'X448', prim: 'key-exchange', hndl: true, rec: 'kex' };
      if (a === 'ED25519' || a === 'ED448') return { ruleId: 'eddsa-keygen', alg: a === 'ED25519' ? 'Ed25519' : 'Ed448' };
      if (a === 'EC') return { ruleId: 'ecdsa-keygen', alg: 'EC' };
      if (a === 'DH' || a === 'DHX') return { ruleId: 'dh-keygen', alg: 'DH', prim: 'key-exchange', hndl: true, rec: 'kex' };
      if (a === 'DSA') return { ruleId: 'dsa-keygen', alg: 'DSA' };
      return null;
    }
    return { ruleId: 'dh-keygen', alg: m[7] ? `DH-${m[7]}` : 'DH', prim: 'key-exchange', hndl: true, rec: 'kex' };
  },
  prim: 'key-material', threat: 'shor-broken', rec: 'sig', conf: 'high',
});
rule({
  id: 'openssl-cli-weak', langs: SHELLISH, hints: ['openssl'], re: /\bopenssl\s+(?:dgst|x509|req|ca|enc)\b[^\n]*?\s-(md5|sha1|des\S*|rc4\S*|bf\S*|aes-128-ecb|aes-256-ecb)\b/m,
  emit(m) {
    const a = m[1].toLowerCase();
    if (a === 'md5' || a === 'sha1') return { ruleId: 'weak-hash', alg: a === 'md5' ? 'MD5' : 'SHA-1', prim: 'hash', rec: 'hash' };
    const c = classifyCipher(a);
    return c ? { ruleId: c.rec === 'ecb' ? 'ecb-mode' : 'weak-cipher', alg: c.alg, threat: c.threat, rec: c.rec } : null;
  },
  prim: 'encryption', threat: 'classically-weak', rec: 'cipher',
});
rule({
  id: 'ssh-keygen', langs: SHELLISH, hints: ['ssh-keygen'], re: /\bssh-keygen\b[^\n]*?-t\s+(rsa|dsa|ecdsa|ed25519)\b(?:[^\n]*?-b\s+(\d{3,5}))?/m,
  emit: (m) => ({ alg: { rsa: rsaLabel(m[2] ? Number(m[2]) : null), dsa: 'DSA', ecdsa: `ECDSA${m[2] ? ' P-' + m[2] : ''}`, ed25519: 'Ed25519' }[m[1]] }),
  prim: 'key-material', threat: 'shor-broken', rec: 'ssh-key',
});

// ===== SSH material and sshd config =====
rule({
  id: 'ssh-public-key', langs: KEYTEXT, hints: ['ssh-rsa', 'ssh-dss', 'ecdsa-sha2-', 'ssh-ed25519'],
  re: /(?:^|[\s"'=])(ssh-rsa|ssh-dss|ecdsa-sha2-nistp(?:256|384|521)|sk-ecdsa-sha2-nistp256@openssh\.com|ssh-ed25519|sk-ssh-ed25519@openssh\.com)\s+AAAA[0-9A-Za-z+/]{20,}={0,3}/m,
  emit: (m) => ({ alg: describeSsh(m[1]) }),
  prim: 'key-material', threat: 'shor-broken', rec: 'ssh-key', effort: 'S',
});
function describeSsh(t) {
  if (t === 'ssh-rsa') return 'RSA (SSH)';
  if (t === 'ssh-dss') return 'DSA (SSH)';
  if (t.includes('ecdsa')) return `ECDSA P-${(/nistp(\d+)/.exec(t) || [])[1] || '256'}`;
  return 'Ed25519 (SSH)';
}
rule({
  id: 'ssh-classical-kex', langs: ['config', 'text', 'shell', 'yaml'], hints: ['kexalgorithms'], re: /^[ \t]*KexAlgorithms[ \t=]+([^\n#]+)/im,
  emit(m) {
    // OpenSSH list syntax: a leading '-' removes the listed algorithms from the default set, a
    // leading '+' appends them and a leading '^' puts them first. In those three forms the
    // default set (which offers mlkem768x25519-sha256 on OpenSSH 10+) stays in place, so only
    // a plain list can be "classical only".
    const raw = m[1].trim();
    const mode = /^[-+^]/.test(raw) ? raw[0] : '';
    if (mode === '-') return null; // removing algorithms never adds classical-only exposure
    const list = raw.replace(/^[-+^]/, '');
    const out = [];
    if (/diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1/.test(list))
      out.push({ ruleId: 'ssh-weak-kex', alg: 'DH with SHA-1', threat: 'classically-weak', rec: 'ssh' });
    if (!mode && !PQ_GROUP.test(list)) out.push({ alg: `ECDH/DH (${list.split(',').slice(0, 2).join(', ')})`.slice(0, 60) });
    return out;
  },
  prim: 'key-exchange', threat: 'shor-broken', hndl: true, rec: 'ssh',
});
rule({
  id: 'ssh-legacy-hostkey', langs: ['config', 'text', 'shell', 'yaml'], hints: ['hostkeyalgorithms', 'pubkeyaccepted'],
  re: /^[ \t]*(?:HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes)[ \t=]+[^\n]*?\+?(ssh-rsa|ssh-dss)\b/im,
  emit: (m) => ({ alg: m[1] === 'ssh-rsa' ? 'RSA with SHA-1 (ssh-rsa)' : 'DSA (ssh-dss)' }),
  prim: 'signature', threat: 'classically-weak', rec: 'ssh-key',
});
rule({
  id: 'ssh-host-key', langs: ['config'], hints: ['hostkey'], re: /^[ \t]*HostKey[ \t]+\S*ssh_host_(rsa|dsa|ecdsa|ed25519)_key\b/im,
  emit: (m) => ({ alg: { rsa: 'RSA (SSH)', dsa: 'DSA (SSH)', ecdsa: 'ECDSA P-256', ed25519: 'Ed25519 (SSH)' }[m[1]] }),
  prim: 'signature', threat: 'shor-broken', rec: 'ssh-key', conf: 'medium',
});

// ===== Web server / OpenSSL / platform TLS config =====
rule({
  id: 'tls-legacy-protocol', langs: CONF, hints: ['ssl_protocols', 'sslprotocol', 'sslproxyprotocol', 'ssl-protocols', 'minprotocol', 'ssl-min-ver', 'enabled-protocols', 'ssl.protocol'],
  re: /^[ \t]*["']?(?:ssl_protocols|SSLProtocol|SSLProxyProtocol|ssl-protocols|nginx\.ingress\.kubernetes\.io\/ssl-protocols|MinProtocol|ssl-min-ver|server\.ssl\.enabled-protocols|server\.ssl\.protocol)["']?[ \t]*[:=]?[ \t]*([^;\n#]+)/im,
  emit(m) {
    const name = m[0].trim().split(/[\s:=]/)[0];
    let list = m[1];
    if (/MinProtocol|ssl-min-ver/i.test(name)) {
      const v = list.trim().replace(/^["']|["']$/g, '');
      list = /^(SSLv3|TLSv1(\.0)?|TLSv1\.1)$/i.test(v) ? v : '';
    }
    const legacy = legacyProtocols(list);
    return legacy.length ? { alg: legacy.join(', ') } : null;
  },
  prim: 'protocol', threat: 'classically-weak', rec: 'tls-legacy',
});
rule({
  id: 'tls-classical-kex', langs: CONF, hints: ['ecdh_curve', 'ecdh-curve', 'curves', 'groups', 'namedgroups'],
  guard: (t) => /ssl|tls/i.test(t),
  re: /^[ \t]*["']?(?:ssl_ecdh_curve|ssl-ecdh-curve|nginx\.ingress\.kubernetes\.io\/ssl-ecdh-curve|SSLOpenSSLConfCmd[ \t]+(?:Curves|Groups)|Groups|Curves|jdk\.tls\.namedGroups)["']?[ \t]*[:=]?[ \t]*["']?([^;\n#"']+)/m,
  emit: (m) => curveListResult(m[1].trim()),
  prim: 'key-exchange', threat: 'shor-broken', hndl: true, rec: 'tls',
});
rule({
  id: 'tls-classical-kex', langs: ['yaml', 'config'], hints: ['ciphers'],
  re: /^[ \t]*(?:server\.ssl\.ciphers|ciphers)[ \t]*[:=][ \t]*["']?([^\n#"']*TLS_(?:ECDHE|DHE)_[^\n#"']*)/m,
  guard: (t) => /\bssl\b|server\.ssl/i.test(t) && !/named-?groups|namedGroups|ecdh[-_]curve|^\s*(?:groups|curves)\s*[:=]/im.test(t) && !PQ_GROUP.test(t),
  emit: (m) => ({ alg: `ECDH/DH (${(m[1].match(/TLS_(ECDHE|DHE)/g) || []).map((x) => x.slice(4)).filter((v, i, a) => a.indexOf(v) === i).join(', ')} suites)` }),
  prim: 'key-exchange', threat: 'shor-broken', hndl: true, rec: 'tls', conf: 'medium',
});
rule({
  id: 'tls-default-groups', langs: ['config'], hints: ['ssl_protocols', 'sslprotocol', 'ssl_certificate', 'sslengine'],
  re: /^[ \t]*(?:ssl_protocols|SSLProtocol)\b[^\n]*/im,
  guard: (t) => !/ssl_ecdh_curve|SSLOpenSSLConfCmd\s+(?:Curves|Groups)|^\s*Groups\s*=/im.test(t),
  // nginx's default ssl_ecdh_curve is 'auto' (OpenSSL's default group list). OpenSSL 3.5+ offers
  // X25519MLKEM768 by default, older versions do not, so this is unverifiable from config alone.
  alg: 'TLS groups not set (PQ hybrid only with OpenSSL 3.5+)', prim: 'key-exchange', threat: 'shor-broken', hndl: true, rec: 'tls-default', conf: 'low', maxSeverity: 'medium',
});
rule({
  id: 'openssl-cnf-defaults', langs: ['config'], hints: ['default_bits', 'default_md'], re: /^[ \t]*(?:default_bits[ \t]*=[ \t]*(\d{3,5})|default_md[ \t]*=[ \t]*(md5|sha1)\b)/im,
  emit: (m) => (m[1] ? { ruleId: 'rsa-keygen', alg: rsaLabel(Number(m[1])), prim: 'key-material', threat: 'shor-broken', rec: 'cert' } : { ruleId: 'weak-hash', alg: m[2] === 'md5' ? 'MD5' : 'SHA-1', prim: 'hash', threat: 'classically-weak', rec: 'hash' }),
  prim: 'key-material', threat: 'shor-broken', rec: 'cert',
});

// Minimum version settings of PostgreSQL, Dovecot, Envoy, Traefik and Kubernetes components.
rule({
  id: 'tls-legacy-protocol', langs: CONF, hints: ['ssl_min_protocol', 'tls-min-version', 'tls_min_version', 'tlsminversion', 'tls_minimum_protocol_version', 'versiontls1'],
  re: /\b(?:ssl_min_protocol(?:_version)?|tls-min-version|tls_min_version|tlsMinVersion|tls_minimum_protocol_version|minVersion)["']?[ \t]*[:=][ \t]*["']?(SSLv3|TLSv1(?:[._][01])?|VersionTLS1[01]|TLS1[._][01])(?=["'\s;,#]|$)/m,
  emit: (m) => ({ alg: /^SSL/.test(m[1]) ? 'SSLv3' : /1[._]?1$/.test(m[1]) ? 'TLSv1.1' : 'TLSv1' }),
  prim: 'protocol', threat: 'classically-weak', rec: 'tls-legacy',
});

// ===== Cloud / IaC =====
rule({
  id: 'kms-classical-key', langs: [...CONF, 'terraform'], hints: ['key_spec', 'keyspec', 'customer_master_key_spec'],
  re: /\b(?:customer_master_key_spec|key_spec|KeySpec|CustomerMasterKeySpec)["']?\s*[:=]\s*["']?(RSA_\d{4}|ECC_NIST_P\d{3}|ECC_SECG_P256K1)\b/,
  emit(m, ctx) {
    const v = m[1];
    const enc = /ENCRYPT_DECRYPT/.test(ctx.around(400));
    const alg = v.startsWith('RSA') ? `RSA-${v.slice(4)}` : v === 'ECC_SECG_P256K1' ? 'ECDSA secp256k1' : `ECDSA P-${v.slice(10)}`;
    if (v.startsWith('RSA') && enc) return { alg, prim: 'encryption', hndl: true, rec: 'kms-encrypt' };
    return { alg };
  },
  prim: 'signature', threat: 'shor-broken', rec: 'kms',
});
rule({
  id: 'aws-elb-policy', langs: [...CONF, 'terraform'], hints: ['ssl_policy', 'sslpolicy'],
  re: /\b(?:ssl_policy|SslPolicy)["']?\s*[:=]\s*["']?(ELBSecurityPolicy-[\w-]+)/,
  emit(m) {
    const p = m[1];
    if (/-PQ-/.test(p)) return null;
    const out = [{ ruleId: 'tls-classical-kex', alg: `ECDHE only (${p})`.slice(0, 60), prim: 'key-exchange', threat: 'shor-broken', hndl: true, rec: 'elb-policy' }];
    if (/2016-08|2015-05|TLS-1-0|TLS-1-1|2015-03|2014-|2011-/.test(p)) out.push({ ruleId: 'tls-legacy-protocol', alg: `TLSv1 allowed (${p})`.slice(0, 60), prim: 'protocol', threat: 'classically-weak', hndl: false, rec: 'elb-policy' });
    return out;
  },
  prim: 'protocol', threat: 'shor-broken', rec: 'elb-policy',
});
rule({
  id: 'tls-legacy-protocol', langs: [...CONF, 'terraform'], hints: ['minimum_protocol_version', 'min_tls_version', 'minimumprotocolversion', 'mintlsversion'],
  re: /\b(?:minimum_protocol_version|MinimumProtocolVersion|min_tls_version|minimum_tls_version|MinTlsVersion|minTlsVersion)["']?\s*[:=]\s*["']?(SSLv3|TLSv1(?:_2016)?|TLSv1\.1_2016|TLS1_0|TLS1_1|1\.0|1\.1|TLS_1_0|TLS_1_1)["'\s]/,
  emit: (m) => ({ alg: /1[._]1/.test(m[1]) ? 'TLSv1.1' : m[1] === 'SSLv3' ? 'SSLv3' : 'TLSv1' }),
  prim: 'protocol', threat: 'classically-weak', rec: 'tls-legacy',
});
rule({
  id: 'tf-tls-private-key', langs: ['terraform'], hints: ['tls_private_key', 'tls_self_signed_cert'],
  re: /\balgorithm\s*=\s*"(RSA|ECDSA|ED25519)"/,
  guard: (t) => /resource\s+"tls_private_key"/.test(t),
  emit(m, ctx) {
    const win = ctx.after(200);
    if (m[1] === 'RSA') return { alg: rsaLabel(num(/rsa_bits\s*=\s*(\d{3,5})/, win) || 2048) };
    if (m[1] === 'ECDSA') return { alg: `ECDSA ${normCurve((/ecdsa_curve\s*=\s*"(\w+)"/.exec(win) || [])[1] || 'P224')}` };
    return { alg: 'Ed25519' };
  },
  prim: 'key-material', threat: 'shor-broken', rec: 'keymat',
});
// AWS ACM (key_algorithm) and Google Cloud KMS (algorithm) key types.
rule({
  id: 'cloud-key-algorithm', langs: ['terraform', 'yaml', 'json'], hints: ['algorithm'],
  re: /\b(?:key_algorithm|KeyAlgorithm|algorithm)["']?\s*[:=]\s*["']?(?:(RSA_\d{4}|EC_(?:prime256v1|secp384r1|secp521r1))|(RSA_SIGN_\w+|EC_SIGN_\w+)|(RSA_DECRYPT_OAEP_\w+))\b/,
  emit(m) {
    const bits = num(/_(2048|3072|4096)(?:_|$)/, m[1] || m[2] || m[3]);
    if (m[1]) return { alg: m[1].startsWith('RSA') ? `RSA-${m[1].slice(4)}` : `ECDSA ${normCurve(m[1].slice(3))}`, prim: 'certificate', rec: 'cert' };
    if (m[3]) return { ruleId: 'kms-classical-key', alg: rsaLabel(bits), prim: 'encryption', hndl: true, rec: 'kms-encrypt' };
    return { ruleId: 'kms-classical-key', alg: m[2].startsWith('RSA') ? rsaLabel(bits) : `ECDSA ${normCurve((/P\d{3}|SECP256K1/.exec(m[2]) || [])[0]) || ''}`.trim() };
  },
  prim: 'signature', threat: 'shor-broken', rec: 'kms',
});
rule({
  id: 'cert-manager-key', langs: ['yaml'], hints: ['algorithm'], re: /^[ \t]*algorithm:[ \t]*["']?(RSA|ECDSA|Ed25519)\b/m,
  guard: (t) => /cert-manager\.io/.test(t),
  emit(m, ctx) {
    const size = num(/^[ \t]*size:[ \t]*(\d{3,5})/m, ctx.around(200));
    if (m[1] === 'RSA') return { alg: rsaLabel(size || 2048) };
    if (m[1] === 'ECDSA') return { alg: `ECDSA P-${size || 256}` };
    return { alg: 'Ed25519' };
  },
  prim: 'certificate', threat: 'shor-broken', rec: 'cert',
});

// ===== Package manifests =====
const LEGACY_LIBS = {
  'node-rsa': ['RSA', 'shor-broken'], jsrsasign: ['RSA or ECDSA', 'shor-broken'], elliptic: ['ECDSA or ECDH', 'shor-broken'],
  ursa: ['RSA', 'shor-broken'], keypair: ['RSA', 'shor-broken'], jsencrypt: ['RSA', 'shor-broken'], 'node-forge': ['RSA', 'shor-broken'],
  secp256k1: ['ECDSA secp256k1', 'shor-broken'], eccrypto: ['ECDH secp256k1', 'shor-broken'], 'crypto-js': ['MD5, SHA-1, DES (library)', 'classically-weak'],
  pycrypto: ['unmaintained (PyCrypto)', 'classically-weak'], rsa: ['RSA', 'shor-broken'], ecdsa: ['ECDSA', 'shor-broken'],
  'x25519-dalek': ['X25519', 'shor-broken'], 'ed25519-dalek': ['Ed25519', 'shor-broken'], p256: ['ECDSA P-256', 'shor-broken'],
  p384: ['ECDSA P-384', 'shor-broken'], k256: ['ECDSA secp256k1', 'shor-broken'], dsa: ['DSA', 'shor-broken'],
};
rule({
  id: 'legacy-crypto-dependency', langs: ['manifest'], hints: Object.keys(LEGACY_LIBS),
  re: /^[ \t]*["']?(node-rsa|jsrsasign|elliptic|ursa|keypair|jsencrypt|node-forge|secp256k1|eccrypto|crypto-js|pycrypto|rsa|ecdsa|x25519-dalek|ed25519-dalek|p256|p384|k256|dsa)["']?(?:\[[^\]]*\])?[ \t]*(?:["']?[ \t]*:[ \t]*["'{]|=|[<>~!]=?|==|$|,)/m,
  emit(m, ctx) {
    const lib = m[1];
    const file = ctx.path.toLowerCase();
    const npm = /package\.json$/.test(file);
    const py = /requirements|pyproject|pipfile|setup\.py/.test(file);
    const cargo = /cargo\.toml$/.test(file);
    const npmLibs = ['node-rsa', 'jsrsasign', 'elliptic', 'ursa', 'keypair', 'jsencrypt', 'node-forge', 'secp256k1', 'eccrypto', 'crypto-js'];
    const pyLibs = ['pycrypto', 'rsa', 'ecdsa'];
    const cargoLibs = ['x25519-dalek', 'ed25519-dalek', 'p256', 'p384', 'k256', 'dsa', 'rsa', 'ecdsa'];
    if ((npm && !npmLibs.includes(lib)) || (py && !pyLibs.includes(lib)) || (cargo && !cargoLibs.includes(lib)) || (!npm && !py && !cargo)) return null;
    if (npm && !/^\s*"/.test(ctx.lineText)) return null;
    const [alg, threat] = LEGACY_LIBS[lib];
    const kex = /^(ECDH|X25519)/.test(alg);
    return { alg: `${alg} via ${lib}`.slice(0, 60), threat, prim: kex ? 'key-exchange' : threat === 'classically-weak' ? 'encryption' : 'signature', hndl: kex };
  },
  prim: 'signature', threat: 'shor-broken', rec: 'dep', conf: 'medium',
});

// ---------- post-quantum (good) signals ----------
// Reported separately as pqSignals, never as findings. Comment lines and docs do not count.

export const PQ_RULES = [];
function pq(def) {
  const flags = def.re.flags.includes('g') ? def.re.flags : def.re.flags + 'g';
  PQ_RULES.push({ ...def, re: new RegExp(def.re.source, flags) });
}
const PQ_LANGS = [...CODE, ...CONF, 'manifest', 'pem'];
pq({ id: 'pq-hybrid-tls', langs: PQ_LANGS, hints: ['mlkem', 'kyber'], re: /\b(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|X25519Kyber768(?:Draft00)?)\b/i, alg: (m) => (/kyber/i.test(m[1]) ? 'X25519Kyber768 (pre-standard draft)' : m[1].replace(/mlkem/i, 'MLKEM')) });
pq({ id: 'pq-hybrid-ssh', langs: PQ_LANGS, hints: ['mlkem768x25519', 'sntrup761x25519'], re: /\b(mlkem768x25519-sha256|sntrup761x25519-sha512)\b/, alg: (m) => m[1] });
pq({ id: 'pq-ml-kem', langs: PQ_LANGS, hints: ['ml-kem', 'ml_kem', 'mlkem'], re: /\b(?:ML[-_]?KEM[-_]?(512|768|1024)(?![a-z0-9])|mlkem\.(?:GenerateKey|NewDecapsulationKey|NewEncapsulationKey|EncapsulationKey|DecapsulationKey)(768|1024)|ml_kem(512|768|1024)|MLKEM(512|768|1024)\b)/i, alg: (m) => `ML-KEM-${m[1] || m[2] || m[3] || m[4]}` });
pq({ id: 'pq-ml-kem', langs: PQ_LANGS, hints: ['ml-kem', 'ml_kem', 'mlkem'], re: /['"`](ML-KEM|ml-kem)['"`]|\bMLKem\./, alg: () => 'ML-KEM' });
pq({ id: 'pq-ml-dsa', langs: PQ_LANGS, hints: ['ml-dsa', 'ml_dsa', 'mldsa'], re: /\b(?:ML[-_]?DSA[-_]?(44|65|87)|ml_dsa(44|65|87)|MLDSA(44|65|87))\b/i, alg: (m) => `ML-DSA-${m[1] || m[2] || m[3]}` });
pq({ id: 'pq-ml-dsa', langs: PQ_LANGS, hints: ['ml-dsa', 'mldsa'], re: /['"`](ML-DSA|ml-dsa)['"`]|\bMLDsa\./, alg: () => 'ML-DSA' });
pq({ id: 'pq-slh-dsa', langs: PQ_LANGS, hints: ['slh-dsa', 'slh_dsa', 'slhdsa', 'sphincs'], re: /\b(?:SLH[-_]?DSA|slh_dsa|SPHINCS\+?)/i, alg: () => 'SLH-DSA' });
pq({ id: 'pq-library', langs: PQ_LANGS, hints: ['oqs', 'liboqs', '@noble/post-quantum', 'circl', 'bouncycastle.pqc', 'pqcrypto'], re: /\b(liboqs(?:-python|-go|-java|-node)?|oqs-provider|oqsprovider|OQS_(?:KEM|SIG)_new|import\s+oqs\b|from\s+oqs\b|@noble\/post-quantum|cloudflare\/circl|org\.bouncycastle\.pqc|pqcrypto[\w-]*)/, alg: (m) => `PQ library (${m[1].replace(/^(import|from)\s+/, '')})` });
pq({ id: 'pq-dependency', langs: ['manifest'], hints: ['mlkem', 'kyber', 'ml-kem', 'ml-dsa', 'slh-dsa', 'fips20', 'dilithium', 'quantcrypt'], re: /^[ \t]*["']?(mlkem|crystals-kyber|ml-kem|ml-dsa|slh-dsa|fips20[345]|kyber-py|dilithium-py|quantcrypt|pqc-kyber)["']?[ \t]*(?:[:=<>~!]|$)/m, alg: (m) => `PQ library (${m[1]})` });
pq({ id: 'pq-kms', langs: [...CONF, 'terraform'], hints: ['ml_dsa_'], re: /\b(ML_DSA_(44|65|87))\b/, alg: (m) => `ML-DSA-${m[2]} (AWS KMS)` });
pq({ id: 'pq-elb-policy', langs: [...CONF, 'terraform'], hints: ['-pq-'], re: /\b(ELBSecurityPolicy-[\w-]*-PQ-[\w-]+)/, alg: () => 'X25519MLKEM768 (AWS ELB PQ policy)' });
pq({ id: 'pq-go-default', langs: GO, hints: ['tls.x25519mlkem768'], re: /\btls\.(X25519MLKEM768)\b/, alg: () => 'X25519MLKEM768' });
pq({ id: 'pq-legacy-name', langs: PQ_LANGS, hints: ['kyber', 'dilithium'], re: /\b(Kyber(?:512|768|1024)|Dilithium[235])\b/, alg: (m) => `${m[1]} (pre-standard name)` });

/** Rules indexed by language for fast lookup. */
export function rulesFor(lang, table = RULES) {
  return table.filter((r) => r.langs === '*' || r.langs.includes(lang));
}
