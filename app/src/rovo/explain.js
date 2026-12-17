// Plain-language explanations of a finding: why it breaks, HNDL exposure,
// the replacement and a before/after hint. Every standard named here is linked
// in the finding's own recommendation.references (app/src/scanner/recommendations.js).

import { RECS } from '../scanner/recommendations.js';

const THREAT_TEXT = {
  'shor-broken':
    "Shor's algorithm, run on a large enough quantum computer, solves integer factoring and discrete logarithms efficiently. RSA, DH, DSA and all elliptic-curve schemes (ECDH, ECDSA, Ed25519, X25519) rest on exactly those problems, so bigger keys do not help: the algorithm itself has to change.",
  'grover-weakened':
    "Grover's algorithm speeds up brute-force key search quadratically, which in theory halves the effective bit strength of a symmetric key or hash preimage. The fix is a larger key or digest (AES-256, SHA-384), not a new kind of algorithm.",
  'classically-weak':
    'This one does not need a quantum computer: it is already broken or deprecated by classical attacks today, so it is worth fixing regardless of the quantum timeline.',
};

// A committed post-quantum private key (e.g. ML-DSA-65) is reported as key material with threat
// 'classically-weak': the algorithm is sound, the secret is not.
const COMMITTED_PQ_KEY =
  'The algorithm itself is post-quantum and not broken by Shor\'s or Grover\'s algorithm. The problem is that the private key sits in the repository: anyone with read access, a fork or an old clone can sign or decrypt as its owner today, with no quantum computer needed.';

const HNDL_YES =
  'Harvest now, decrypt later: this protects confidentiality, so anyone who records the traffic or copies the ciphertext today can store it and decrypt it once a capable quantum computer exists. Data that must stay secret for years is already at risk.';
const HNDL_NO =
  'Harvest now, decrypt later does not apply here: this is not protecting the confidentiality of data in transit or at rest. The risk is future forgery or impersonation, so it can follow the key-exchange work.';

/**
 * Before/after hints by change family and language. "after" names real APIs:
 * Go crypto/mlkem (Go 1.24), Java ML-KEM/ML-DSA (JDK 24, JEP 496/497),
 * liboqs-python, @noble/post-quantum, OpenSSL 3.5 group names, OpenSSH 9.9+ kex names.
 */
const HINTS = {
  kex: {
    js: { before: "crypto.createECDH('prime256v1')", after: "import { ml_kem768 } from '@noble/post-quantum/ml-kem.js'; const { cipherText, sharedSecret } = ml_kem768.encapsulate(peerPublicKey)  // or let TLS 1.3 negotiate X25519MLKEM768" },
    ts: { before: "crypto.createECDH('prime256v1')", after: "import { ml_kem768 } from '@noble/post-quantum/ml-kem.js'; const { cipherText, sharedSecret } = ml_kem768.encapsulate(peerPublicKey)" },
    py: { before: 'ec.ECDH() / dh.generate_parameters(...)', after: "import oqs; kem = oqs.KeyEncapsulation('ML-KEM-768'); ct, shared = kem.encap_secret(peer_public_key)" },
    go: { before: 'ecdh.P256().GenerateKey(rand.Reader)', after: 'dk, _ := mlkem.GenerateKey768(); shared, ct := dk.EncapsulationKey().Encapsulate()  // crypto/mlkem, Go 1.24+' },
    java: { before: 'KeyAgreement.getInstance("ECDH")', after: 'KeyPairGenerator.getInstance("ML-KEM-768") + KEM.getInstance("ML-KEM")  // JDK 24+, JEP 496' },
    kotlin: { before: 'KeyAgreement.getInstance("ECDH")', after: 'KeyPairGenerator.getInstance("ML-KEM-768") + KEM.getInstance("ML-KEM")  // JDK 24+, JEP 496' },
    any: { before: 'ECDH / X25519 / finite-field DH key agreement', after: 'ML-KEM-768 encapsulate / decapsulate (FIPS 203) from your platform crypto library, or let TLS 1.3 negotiate X25519MLKEM768' },
  },
  pke: {
    any: { before: 'RSA-OAEP encrypt(data, rsaPublicKey)', after: 'ML-KEM-768 encapsulate -> derive an AES-256-GCM key -> encrypt(data)  // KEM + symmetric, FIPS 203' },
  },
  sig: {
    js: { before: "crypto.sign('sha256', data, rsaPrivateKey)", after: "import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'; ml_dsa65.sign(...) / ml_dsa65.verify(...)  // check the argument order for your library version" },
    ts: { before: "crypto.sign('sha256', data, rsaPrivateKey)", after: "import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'; ml_dsa65.sign(...) / ml_dsa65.verify(...)" },
    py: { before: 'private_key.sign(data, padding.PSS(...), hashes.SHA256())', after: "import oqs; signer = oqs.Signature('ML-DSA-65'); pk = signer.generate_keypair(); sig = signer.sign(data)" },
    java: { before: 'Signature.getInstance("SHA256withRSA")', after: 'KeyPairGenerator.getInstance("ML-DSA-65") + Signature.getInstance("ML-DSA")  // JDK 24+, JEP 497' },
    kotlin: { before: 'Signature.getInstance("SHA256withRSA")', after: 'KeyPairGenerator.getInstance("ML-DSA-65") + Signature.getInstance("ML-DSA")  // JDK 24+, JEP 497' },
    any: { before: 'RSA / ECDSA / Ed25519 sign and verify', after: 'ML-DSA-65 sign and verify (FIPS 204), behind an algorithm setting so keys can rotate without a code change' },
  },
  jwt: {
    any: { before: "jwt.sign(payload, key, { algorithm: 'RS256' })", after: "jwt.sign(payload, key, { algorithm: config.jwtAlg })  // allow-list from config, short token lifetimes, JWKS rotation" },
  },
  tls: {
    config: { before: 'ssl_ecdh_curve X25519:prime256v1;', after: 'ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;  # needs OpenSSL 3.5+' },
    go: { before: 'CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}', after: 'leave CurvePreferences empty (Go 1.24+ offers X25519MLKEM768 by default) or list tls.X25519MLKEM768 first' },
    any: { before: 'TLS groups limited to classical curves', after: 'TLS 1.3 with X25519MLKEM768 offered first, X25519 as fallback' },
  },
  'tls-default': {
    config: { before: 'ssl_protocols TLSv1.2 TLSv1.3;  # no ssl_ecdh_curve: groups depend on the installed OpenSSL', after: 'ssl_ecdh_curve X25519MLKEM768:X25519;  # explicit, needs OpenSSL 3.5+' },
    any: { before: 'TLS groups left to the library default', after: 'TLS groups set explicitly: X25519MLKEM768 first, X25519 as fallback' },
  },
  'tls-static-rsa': { any: { before: 'cipher suites with static RSA key transport (TLS_RSA_WITH_...)', after: 'TLS 1.3 only, or ECDHE suites with hybrid X25519MLKEM768 groups' } },
  'tls-legacy': { any: { before: 'ssl_protocols TLSv1 TLSv1.1 TLSv1.2;', after: 'ssl_protocols TLSv1.2 TLSv1.3;' } },
  ssh: { any: { before: 'KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256', after: 'KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256  # OpenSSH 9.9+' } },
  'ssh-key': { any: { before: 'ssh-keygen -t rsa -b 2048', after: 'ssh-keygen -t ed25519  # interim; plan PQ host keys when OpenSSH ships them' } },
  cert: { any: { before: 'openssl req -newkey rsa:2048 ...', after: 'openssl req -newkey ML-DSA-65 ...  # OpenSSL 3.5+, once your CA and clients accept ML-DSA' } },
  keymat: { any: { before: 'private key committed to the repository', after: 'delete it, rotate it, load the new key from a secrets manager at runtime' } },
  kms: { any: { before: 'KeySpec: RSA_2048 / ECC_NIST_P256', after: 'KeySpec: ML_DSA_65, KeyUsage: SIGN_VERIFY, then switch the alias' } },
  'elb-policy': { any: { before: 'SslPolicy: ELBSecurityPolicy-2016-08', after: 'SslPolicy: ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09' } },
  hash: {
    js: { before: "crypto.createHash('md5')", after: "crypto.createHash('sha256')" },
    py: { before: 'hashlib.md5(data)', after: 'hashlib.sha256(data)  # or hashlib.md5(data, usedforsecurity=False) for non-security checksums' },
    any: { before: 'MD5 / SHA-1', after: 'SHA-256, SHA-384 or SHA-3' },
  },
  cipher: { any: { before: 'DES / 3DES / RC4 / Blowfish', after: 'AES-256-GCM or ChaCha20-Poly1305' } },
  ecb: { any: { before: 'AES/ECB/PKCS5Padding', after: 'AES/GCM/NoPadding with a fresh 96-bit nonce per message' } },
  aes128: { any: { before: 'AES-128', after: 'AES-256 for data that must stay confidential for decades' } },
  dep: { any: { before: 'classical-only or unmaintained crypto library', after: 'a maintained library with PQ support: OpenSSL 3.5+, liboqs, @noble/post-quantum, BouncyCastle PQC' } },
};

const BY_REPLACE = new Map(Object.entries(RECS).map(([k, v]) => [v.replaceWith, k]));

/** Hint family = the scanner recommendation id, found by its replaceWith text. */
export function hintFamily(f) {
  const r = f.recommendation && f.recommendation.replaceWith;
  if (r && BY_REPLACE.has(r)) return BY_REPLACE.get(r);
  if (f.primitive === 'key-exchange') return 'kex';
  if (f.primitive === 'signature') return 'sig';
  if (f.primitive === 'hash') return 'hash';
  return 'dep';
}

export function hintFor(f) {
  const fam = HINTS[hintFamily(f)] || HINTS.dep;
  const lang = f.language === 'yaml' || f.language === 'terraform' ? 'config' : f.language;
  // Never fall back to another language's snippet: a C# finding must not get a JavaScript hint.
  return fam[lang] || fam.any || HINTS.dep.any;
}

/** Full explanation object for one finding. */
export function explain(f) {
  const rec = f.recommendation || { replaceWith: '', notes: '', references: [] };
  const hint = hintFor(f);
  const why = f.primitive === 'key-material' && f.threat === 'classically-weak' ? COMMITTED_PQ_KEY : THREAT_TEXT[f.threat] || '';
  const hndl = f.hndl ? HNDL_YES : HNDL_NO;
  const lines = [
    `**${f.algorithm}** (${f.primitive}) at \`${f.path}:${f.line}\`, severity ${f.severity}, ${f.context} code, confidence ${f.confidence}.`,
    '',
    `**Why it breaks:** ${why}`,
    '',
    `**Exposure:** ${hndl}`,
    '',
    `**Replace with:** ${rec.replaceWith}${rec.hybrid ? `. During the transition: ${rec.hybrid}` : ''}.`,
    '',
    rec.notes ? `**Notes:** ${rec.notes}` : null,
    rec.notes ? '' : null,
    '**Before:**',
    '```',
    hint.before,
    '```',
    '**After:**',
    '```',
    hint.after,
    '```',
    '',
    `**Effort:** ${f.effort}. **References:** ${(rec.references || []).join(', ')}`,
  ].filter((l) => l !== null);
  return {
    findingId: f.id,
    whyItBreaks: why,
    hndl: { exposed: !!f.hndl, explanation: hndl },
    replaceWith: rec.replaceWith,
    hybrid: rec.hybrid,
    hint,
    references: rec.references || [],
    text: lines.join('\n'),
  };
}
