// Recommendation catalog. Every claim here is tied to a public standard or vendor doc in `references`.

export const REF = {
  FIPS203: 'https://csrc.nist.gov/pubs/fips/203/final',
  FIPS204: 'https://csrc.nist.gov/pubs/fips/204/final',
  FIPS205: 'https://csrc.nist.gov/pubs/fips/205/final',
  IR8547: 'https://csrc.nist.gov/pubs/ir/8547/final',
  CNSA2: 'https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF',
  TLS_HYBRID: 'https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/',
  OPENSSH_PQ: 'https://www.openssh.com/pq.html',
  OPENSSL_35: 'https://openssl-library.org/news/openssl-3.5-notes/',
  GO_TLS: 'https://pkg.go.dev/crypto/tls#CurveID',
  AWS_ELB_PQ: 'https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html',
  AWS_KMS_MLDSA: 'https://docs.aws.amazon.com/kms/latest/developerguide/mldsa.html',
  AWS_KMS_SPECS: 'https://docs.aws.amazon.com/kms/latest/developerguide/symm-asymm-choose-key-spec.html',
  JOSE_MLDSA: 'https://datatracker.ietf.org/doc/draft-ietf-cose-dilithium/',
  SP800_131A: 'https://csrc.nist.gov/pubs/sp/800/131/a/r2/final',
  SP800_52: 'https://csrc.nist.gov/pubs/sp/800/52/r2/final',
};

/**
 * Catalog keyed by recommendation id. `effort` is the default effort for findings using it.
 * @type {Record<string, {replaceWith: string, hybrid?: string, notes: string, references: string[], effort: 'S'|'M'|'L'}>}
 */
export const RECS = {
  kex: {
    replaceWith: 'ML-KEM-768 (FIPS 203)',
    hybrid: 'X25519MLKEM768 (classical X25519 + ML-KEM-768)',
    notes:
      'Key agreement based on ECDH or finite-field DH is broken by Shor\'s algorithm, and traffic recorded today can be decrypted later (harvest now, decrypt later). Prefer a hybrid KEM so security never drops below the classical scheme. NIST IR 8547 (final, 2026) deprecates these algorithms after 2030 and disallows them after 2035.',
    references: [REF.FIPS203, REF.IR8547, REF.TLS_HYBRID, REF.CNSA2],
    effort: 'M',
  },
  pke: {
    replaceWith: 'ML-KEM-768 (FIPS 203) to wrap a fresh AES-256-GCM key',
    hybrid: 'X25519MLKEM768 or an HPKE construction with ML-KEM',
    notes:
      'RSA encryption (OAEP or PKCS#1 v1.5) protects confidentiality and is broken by Shor\'s algorithm, so ciphertexts stored or captured today are exposed. Replace with a KEM plus symmetric encryption. PKCS#1 v1.5 encryption is also vulnerable to padding-oracle attacks today.',
    references: [REF.FIPS203, REF.IR8547, REF.CNSA2],
    effort: 'M',
  },
  sig: {
    replaceWith: 'ML-DSA-65 (FIPS 204)',
    hybrid: 'Composite ML-DSA + ECDSA or Ed25519 while verifiers migrate; SLH-DSA (FIPS 205) for long-lived roots and firmware',
    notes:
      'RSA, ECDSA, EdDSA and DSA signatures are broken by Shor\'s algorithm. Signatures are not exposed to harvest-now-decrypt-later, so the urgency is lower than key exchange, but long-lived keys (code signing, roots, firmware) need a plan now. Add algorithm agility so keys can rotate without a code change.',
    references: [REF.FIPS204, REF.FIPS205, REF.IR8547, REF.CNSA2],
    effort: 'M',
  },
  jwt: {
    replaceWith: 'ML-DSA (FIPS 204) once JOSE registration is final; algorithm agility now',
    hybrid: 'Short-lived tokens plus JWKS rotation so the alg can change without redeploying verifiers',
    notes:
      'RS*, PS* and ES* JWT algorithms rely on RSA or ECDSA. The ML-DSA JOSE/COSE specification is still an IETF draft, so the practical step today is agility: never hardcode the alg, accept a list from configuration, and keep token lifetimes short.',
    references: [REF.FIPS204, REF.JOSE_MLDSA, REF.IR8547],
    effort: 'S',
  },
  tls: {
    replaceWith: 'TLS 1.3 with hybrid X25519MLKEM768 offered first',
    hybrid: 'X25519MLKEM768, keep X25519 as fallback',
    notes:
      'TLS key exchange with only classical groups is exposed to harvest-now-decrypt-later. OpenSSL 3.5+ supports X25519MLKEM768 and Go 1.24+ enables it by default when CurvePreferences is left empty. Listing curves explicitly without a hybrid group switches it off.',
    references: [REF.TLS_HYBRID, REF.FIPS203, REF.OPENSSL_35, REF.GO_TLS],
    effort: 'S',
  },
  'tls-default': {
    replaceWith: 'Set the TLS groups explicitly: X25519MLKEM768 first, X25519 as fallback',
    hybrid: 'ssl_ecdh_curve X25519MLKEM768:X25519; (nginx) or SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519 (Apache)',
    notes:
      'This server sets TLS protocols but not the key-exchange groups, so it uses the OpenSSL default list. OpenSSL 3.5 and later offer the hybrid X25519MLKEM768 by default; older versions offer classical groups only, which are exposed to harvest-now-decrypt-later. Setting the groups explicitly makes the result verifiable from the config instead of depending on the installed OpenSSL.',
    references: [REF.OPENSSL_35, REF.TLS_HYBRID, REF.FIPS203],
    effort: 'S',
  },
  'tls-static-rsa': {
    replaceWith: 'ECDHE or hybrid X25519MLKEM768 key exchange (TLS 1.3)',
    notes:
      'Static RSA key transport has no forward secrecy: one stolen private key, or a future quantum computer, decrypts every recorded session. TLS 1.3 removed it entirely.',
    references: [REF.SP800_52, REF.TLS_HYBRID, REF.FIPS203],
    effort: 'S',
  },
  'tls-legacy': {
    replaceWith: 'TLS 1.2 minimum, TLS 1.3 preferred',
    notes: 'SSL 3.0, TLS 1.0 and TLS 1.1 are deprecated (RFC 8996) and broken or weak today, before any quantum threat.',
    references: [REF.SP800_52, 'https://www.rfc-editor.org/rfc/rfc8996'],
    effort: 'S',
  },
  ssh: {
    replaceWith: 'mlkem768x25519-sha256 key exchange (OpenSSH 9.9+, default since 10.0)',
    hybrid: 'sntrup761x25519-sha512 for older peers',
    notes:
      'SSH sessions negotiated with classical key exchange are exposed to harvest-now-decrypt-later. Host and user keys (RSA, ECDSA, Ed25519) are signatures and can follow later.',
    references: [REF.OPENSSH_PQ, REF.FIPS203],
    effort: 'S',
  },
  'ssh-key': {
    replaceWith: 'Rotate to Ed25519 now; plan PQ signatures when OpenSSH ships them',
    notes:
      'SSH user and host keys authenticate a session. They are broken by Shor\'s algorithm but not exposed to harvest-now-decrypt-later. DSA keys are already disabled in modern OpenSSH.',
    references: [REF.OPENSSH_PQ, REF.IR8547],
    effort: 'S',
  },
  cert: {
    replaceWith: 'ML-DSA certificates (FIPS 204) when your CA and clients support them',
    hybrid: 'Composite or dual certificate chains during the transition',
    notes:
      'Certificates bind an RSA or EC public key that a quantum computer could forge signatures for. Inventory them now, shorten lifetimes and automate issuance so the algorithm can change in one place.',
    references: [REF.FIPS204, REF.FIPS205, REF.IR8547],
    effort: 'L',
  },
  keymat: {
    replaceWith: 'Remove from the repository, rotate, and load from a secrets manager',
    notes:
      'A private key committed to source control should be treated as compromised today, regardless of algorithm. After rotation, generate the replacement with a post-quantum or hybrid algorithm where the consumer supports it.',
    references: [REF.IR8547],
    effort: 'S',
  },
  kms: {
    replaceWith: 'ML_DSA_65 key spec for signing keys (AWS KMS)',
    notes:
      'RSA_* and ECC_* KMS key specs are classical. AWS KMS supports ML_DSA_44, ML_DSA_65 and ML_DSA_87 for SIGN_VERIFY keys. Key specs cannot change after creation, so plan a new key and an alias switch.',
    references: [REF.AWS_KMS_MLDSA, REF.FIPS204],
    effort: 'M',
  },
  'kms-encrypt': {
    replaceWith: 'A symmetric AES-256 KMS key (SYMMETRIC_DEFAULT) for envelope encryption',
    notes:
      'An RSA_* KMS key with ENCRYPT_DECRYPT usage is broken by Shor\'s algorithm, so data keys wrapped with it today are exposed to harvest-now-decrypt-later. Symmetric KMS keys use AES-256-GCM, which is not broken by Shor\'s algorithm. Key specs cannot change after creation: create a symmetric key, re-wrap the data keys, then switch the alias. If encryption has to happen outside KMS with a public key, plan ML-KEM-768 (FIPS 203) on the client.',
    references: [REF.AWS_KMS_SPECS, REF.IR8547, REF.FIPS203],
    effort: 'M',
  },
  'elb-policy': {
    replaceWith: 'ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09 (or the FIPS-PQ variant)',
    notes:
      'AWS ALB and NLB offer post-quantum TLS policies with hybrid X25519MLKEM768. Via CLI, CloudFormation or Terraform the default is still ELBSecurityPolicy-2016-08, which also allows TLS 1.0.',
    references: [REF.AWS_ELB_PQ, REF.TLS_HYBRID],
    effort: 'S',
  },
  hash: {
    replaceWith: 'SHA-256, SHA-384 or SHA-3',
    notes:
      'MD5 and SHA-1 are broken by classical collision attacks today. If the use is a non-security checksum (cache key, ETag), mark it as such (for example usedforsecurity=False in Python) so it stops showing up in audits.',
    references: [REF.SP800_131A],
    effort: 'S',
  },
  cipher: {
    replaceWith: 'AES-256-GCM or ChaCha20-Poly1305',
    notes: 'DES, 3DES, RC2, RC4 and Blowfish are disallowed or broken by classical attacks today.',
    references: [REF.SP800_131A, REF.CNSA2],
    effort: 'S',
  },
  ecb: {
    replaceWith: 'An authenticated mode: AES-256-GCM',
    notes: 'ECB mode leaks patterns in the plaintext and gives no integrity. This is a classical weakness, independent of key size.',
    references: [REF.SP800_131A],
    effort: 'S',
  },
  aes128: {
    replaceWith: 'AES-256 for data that must stay confidential for decades',
    notes:
      'Grover\'s algorithm halves the effective strength of symmetric keys in theory. NIST still approves AES-128 (IR 8547 draft keeps it), while CNSA 2.0 requires AES-256 for national security systems. Low priority unless the data is long-lived or regulated.',
    references: [REF.IR8547, REF.CNSA2],
    effort: 'S',
  },
  dep: {
    replaceWith: 'A maintained library with post-quantum support (OpenSSL 3.5+, liboqs, @noble/post-quantum, BouncyCastle PQC)',
    notes:
      'This dependency only provides classical public-key crypto, or is unmaintained. Check what it is used for, then plan its replacement together with the call sites the scanner found.',
    references: [REF.FIPS203, REF.FIPS204],
    effort: 'M',
  },
};

export function recommendation(id) {
  const r = RECS[id];
  if (!r) throw new Error(`unknown recommendation ${id}`);
  const out = { replaceWith: r.replaceWith, notes: r.notes, references: [...r.references] };
  if (r.hybrid) out.hybrid = r.hybrid;
  return out;
}
