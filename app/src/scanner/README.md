# PQ Ready scanner engine

Pure JavaScript (ESM, Node 22), no Forge imports, no network, no dependencies. It takes file
contents and returns a cryptographic inventory with post-quantum risk, a migration plan, a
CycloneDX 1.6 CBOM and a diff for pull requests. Public API: `index.js` (contract in `SPEC.md`).

```js
import { scanFiles, buildMigrationPlan, toCBOM, diffFindings } from './index.js';
const scan = scanFiles([{ path: 'src/a.js', content }], { repo: 'acme/api', commit: 'abc123' });
const plan = buildMigrationPlan(scan.findings);
const cbom = toCBOM(scan.findings, { repo: 'acme/api', commit: 'abc123', pqSignals: scan.pqSignals });
const { added, removed } = diffFindings(baseScan.findings, headScan.findings);
```

## Files

| File | Role |
| --- | --- |
| `index.js` | Public API and the `Finding` JSDoc type |
| `scan.js` | Scan loop: triage, rules, PEM parsing, dedupe, findings |
| `rules.js` | Detection rules (168 patterns, 82 rule groups) and 13 post-quantum signal rules |
| `pem.js` | PEM, DER and OpenSSH parsing: reads algorithm OIDs, RSA modulus size and curve, never key bodies |
| `files.js` | Language detection, context classification, skip rules |
| `score.js` | Severity, summary, readiness score |
| `plan.js` | Migration waves and plan items |
| `cbom.js` | CycloneDX 1.6 CBOM |
| `diff.js` | Base vs head comparison |
| `recommendations.js` | Replacement guidance with references (FIPS 203/204/205, NIST IR 8547, CNSA 2.0, IETF, vendor docs) |

## What it detects

Rules are code-shaped (a call, a constructor, a config directive, a manifest entry), scoped to the
languages where that shape exists. A bare word such as "RSA" in prose or an identifier never fires.
A quoted string only counts when it is an exact algorithm name in a place where code uses one, as
described below. Every rule has a cheap substring prefilter, so files that cannot match cost one
`includes()` per rule.

- **JavaScript / TypeScript:** Node `crypto` (`generateKeyPair(Sync)` for rsa, rsa-pss, ec, dsa, dh, ed25519, x25519; `createECDH`, `createDiffieHellman`, `publicEncrypt`, `createSign`, `createHash`, `createCipheriv`), WebCrypto (RSA-OAEP, RSASSA-PKCS1-v1_5, RSA-PSS, ECDSA, ECDH, Ed25519, X25519, only in files that use `subtle`), jsonwebtoken / jose algorithms (RS*, PS*, ES*, EdDSA), node-forge, node-rsa, JSEncrypt, elliptic, tweetnacl, @noble/curves, libsodium, jsrsasign, CryptoJS, promisified `generateKeyPair`, one-shot `crypto.sign` / `crypto.hash`, XML signature URIs, TLS `minVersion`, `ecdhCurve`, `ciphers`.
- **Python:** `cryptography` (rsa, ec, dsa, dh, X25519/Ed25519, OAEP, PKCS1v15, PSS, ECDSA, ECDH, MD5/SHA1, TripleDES, ECB), PyCryptodome (RSA, ECC, DSA, PKCS1_OAEP, pkcs1_15, DSS, DES/DES3/ARC4/Blowfish, AES.MODE_ECB), python-rsa, paramiko keys, `hashlib` (with `usedforsecurity=False` lowering confidence), PyJWT algorithms, `ssl.PROTOCOL_*`, `set_ecdh_curve`, PyNaCl, python-ecdsa, pyOpenSSL, jwcrypto / authlib JWK generation. Names are resolved through the imports of the file, so `from cryptography...ec import ECDSA` and `import padding as asym_padding` count, and a local function with the same name does not.
- **Algorithm names in JavaScript and Python:** a quoted string that is exactly a JWT algorithm (`'RS256'`) or an SSH algorithm (`"ssh-rsa"`, `"ecdh-sha2-nistp256"`) in a list, table, comparison or return value. One finding per list and algorithm type, medium confidence, medium severity at most (SSH key exchange: high at most). Never from comments, docstrings, prose, test titles, TypeScript union types or `disabled_algorithms`.
- **Java / Kotlin:** `KeyPairGenerator`, `Signature`, `KeyAgreement`, `Cipher` (RSA, ECIES, DES, DESede, bare "AES" which defaults to ECB), `MessageDigest`, `KeyFactory`, `SSLContext`, `setEnabledProtocols`, BouncyCastle generators and lightweight API (engines, signers, agreements, digests), `KeyGenerator` / `SecretKeyFactory` with DES, RC2, RC4, Blowfish or old PBE names, HMAC with MD5 or SHA-1, `DigestUtils`, Guava `Hashing.md5()` / `sha1()`, `TlsVersion` and `setProtocols` legacy values, JJWT / Nimbus / jose4j / auth0 JWT and JWE algorithms. Key size from `initialize(n)`, curve from `ECGenParameterSpec`. `getInstance(NAME)` is followed to a string constant in the same file.
- **Go:** `crypto/rsa`, `crypto/ecdsa`, `crypto/ecdh`, `crypto/ed25519`, `crypto/dsa`, `curve25519`, `md5`/`sha1`, `des`/`rc4`, `tls.Config` `MinVersion`, `CurvePreferences` without `X25519MLKEM768` (Go 1.24+ enables it by default only when the list is empty), `TLS_RSA_WITH_*` suites, `x509` key parsers for one algorithm (`ParsePKCS1PrivateKey`, `ParseECPrivateKey`) and `SignatureAlgorithm` values, `rsa.OAEPOptions` / `rsa.PSSOptions`, NaCl `box`, `md4`, golang-jwt signing methods, go-jose and jwx algorithms.
- **C# / .NET:** `RSA.Create`, `RSACryptoServiceProvider`, `ECDsa`, `ECDiffieHellman`, `DSA`, MD5/SHA1, TripleDES/DES/RC2, `CipherMode.ECB`, `SslProtocols`/`SecurityProtocolType` legacy values, `SecurityAlgorithms.*Sha*`.
- **Ruby:** `OpenSSL::PKey` (new, generate, `generate_key`, `public_encrypt`, `sign_pss`, `dh_compute_key` and similar methods), the `ed25519` gem, `Digest` and `OpenSSL::HMAC` with MD5 or SHA-1, `OpenSSL::Cipher`, `ciphers` lists, `ssl_version` and `min_version`.
- **PHP:** `openssl_*` functions, sodium (`sodium_crypto_sign`, `_box`, `_kx`, `_scalarmult`), phpseclib, firebase/php-jwt `Key`, `md5` / `sha1` / `hash*`, `OPENSSL_ALGO_*`, curl and stream legacy TLS constants.
- **Rust, C/C++ (OpenSSL API), Swift (CryptoKit, Security):** key generation, encryption, signatures, weak hashes and ciphers, legacy TLS methods, `SSL_CTX_set1_groups_list` without a hybrid group.
- **Config and infrastructure:** nginx and Apache (`ssl_protocols`, `SSLProtocol` with `all`/`-` handling, `ssl_ciphers` parsed suite by suite for static RSA key transport and weak ciphers, `ssl_ecdh_curve`, `SSLOpenSSLConfCmd Groups`, servers that never set groups), `openssl.cnf` (`MinProtocol`, `Groups`, `default_bits`, `default_md`), Spring `server.ssl.*`, sshd (`KexAlgorithms` without `mlkem768x25519-sha256` or `sntrup761x25519-sha512`, SHA-1 key exchange, `+ssh-rsa`, host keys), Terraform and CloudFormation (`aws_kms_key` RSA/ECC key specs with key usage, ELB `ssl_policy` without a `-PQ-` policy, CloudFront and Azure minimum TLS, `tls_private_key`), AWS ACM and Google Cloud KMS key algorithms, minimum TLS version settings of PostgreSQL, Dovecot, Envoy, Traefik and Kubernetes, cert-manager `privateKey.algorithm`.
- **Key material:** PEM blocks of every common type (PKCS#1, PKCS#8, SEC1, SPKI, X.509 certificates and CSRs, DH parameters, OpenSSH private keys, encrypted keys). The algorithm, RSA size and curve are read from the DER structure. Certificates signed with SHA-1 or MD5 get an extra finding. SSH public keys in `authorized_keys`, `known_hosts` or any config. Binary keystores (`.p12`, `.pfx`, `.jks`, `.p8`, ...) are flagged by path as key material; binary `.der` / `.cer` files are inventoried as certificates. A header string without key data (code that adds or strips PEM armor, templates, `...` placeholders) is not a key and is not reported. A committed post-quantum private key (ML-DSA, ML-KEM, SLH-DSA) is reported as a leaked secret (`threat: classically-weak`), never as a PQ win.
- **Shell and CI:** `openssl genrsa`, `req -newkey`, `ecparam`, `genpkey`, `dhparam`, weak `-md5`/`-sha1`/`-des` flags, `ssh-keygen -t`.
- **Manifests:** package.json, requirements*.txt, pyproject, Cargo.toml entries for classical-only or unmaintained libraries (node-rsa, jsrsasign, elliptic, jsencrypt, node-forge, crypto-js, pycrypto, python-rsa, python-ecdsa, rsa/p256/k256/dalek crates).

### Post-quantum signals (counted toward readiness)

`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `mlkem768x25519-sha256`,
`sntrup761x25519-sha512`, ML-KEM-512/768/1024 (FIPS 203), ML-DSA-44/65/87 (FIPS 204), SLH-DSA
(FIPS 205), AWS KMS `ML_DSA_*` key specs, AWS ELB `-PQ-` TLS policies, Go `tls.X25519MLKEM768` and
`mlkem.GenerateKey768` style calls, ML-DSA certificates (read from the certificate itself), and PQ libraries (liboqs,
oqs-provider, @noble/post-quantum, Cloudflare CIRCL, BouncyCastle PQC, ml-kem / ml-dsa crates).
Pre-standard names (Kyber, Dilithium, X25519Kyber768) are reported with a note. Signals in comments,
docs, tests or vendored code do not count.

## What it skips

Binary files (by extension or a NUL byte in the first 8 KB), files over 1 MiB (configurable with
`opts.maxFileBytes`), minified bundles (`.min.js`, `.map`, or an average line length over 600),
TypeScript declaration files, lockfiles and `.git/`. Skipped files are listed in `result.skipped`
with a reason. Markdown and plain text only get PEM and SSH key checks, never code rules.

## Context

From the path alone, first match wins:

1. **vendor:** `node_modules/`, `vendor/`, `third_party/`, `external/`, `.venv/`, `site-packages/`, `Pods/`, `deps/`, ...
2. **test:** `test/`, `tests/`, `__tests__/`, `spec/`, `fixtures/`, `testdata/`, `mocks/`, `e2e/`, `src/test/`, `*.test.*`, `*.spec.*`, `*_test.go`, `test_*.py`, `*Test.java`, `*_spec.rb`
3. **docs:** `docs/`, `doc/`, `examples/`, `samples/`, and Markdown / reStructuredText / AsciiDoc / text files
4. **production:** everything else

## Severity

```
level = base(threat, hndl, primitive) + context + confidence     (clamped to 1..4)

base:        shor-broken and hndl        4
             shor-broken                 3
             classically-weak            3   (hash: 2)
             grover-weakened             1
context:     production 0, vendor -1, test -2, docs -2
confidence:  high 0, medium 0, low -1   (commented-out code is always low, including the middle of /* */ blocks, Python docstrings and <!-- --> comments)

4 = critical, 3 = high, 2 = medium, 1 = low
```

Per-rule adjustments: a private key committed in production code is raised to `critical` (it is
compromised today, regardless of algorithm). A server TLS config that never sets groups is capped at
`high`, because the real groups depend on the OpenSSL version it runs with.

`hndl` (harvest now, decrypt later) is true for key exchange, key transport and public-key
encryption: anything protecting confidentiality that can be recorded today and decrypted later.
Signatures are not `hndl`.

## Readiness score

```
risk   = sum over findings of WEIGHT[severity]
         WEIGHT = { critical: 8, high: 4, medium: 1.5, low: 0.25 }
base   = 100 * 50 / (50 + risk)
bonus  = min(0.15, 0.05 * number of distinct post-quantum algorithm families in production code)
score  = round(base + (100 - base) * bonus)
```

- No findings means 100. One critical finding gives 86, five give 56.
- The bonus closes part of the remaining gap; it can never lift a score above 100 or hide findings.
  Variants of one algorithm count once (`ML-DSA-65` and `ML-DSA-65 (AWS KMS)` are one family; all
  PQ libraries are one family). One source line counts at most once, so a single
  `KexAlgorithms` line that lists two PQ options adds one family, not two.
- Removed entries do not count: `KexAlgorithms -mlkem768x25519-sha256` or `!X25519MLKEM768` in
  a group list disables PQ and gives no bonus.
- `summary.scoreDetails` returns `risk`, `base`, `pqBonus` and the PQ algorithms counted, so the UI
  can show exactly how the number was produced.

The weights are a product choice, not a published standard. They are fixed here so the score is
reproducible and comparable between scans.

## Migration plan

Each finding is assigned one wave:

- **Wave 1** (stop harvest-now-decrypt-later): production findings with `hndl`, committed private
  keys, and ciphers or protocols that are broken classically today.
- **Wave 2** (authenticity): remaining production signatures, certificates, JWT algorithms, KMS keys, SSH keys.
- **Wave 3** (hygiene): weak hashes, AES-128, legacy dependencies, and everything in test, vendor
  or docs context, plus low-confidence findings.

Within a wave, findings are grouped by change type (TLS config, key exchange, RSA encryption,
signatures, JWT, certificates, key material, SSH config, SSH keys, KMS, hash, cipher, AES-128,
dependency) and module (first path segment, or two segments under `services/`, `packages/`,
`apps/`, `libs/`, `cmd/`, ...). One group becomes one `PlanItem` with a stable key
`pq-w{wave}-{change}-{module}`, so re-running the plan updates the same Jira issues. Priority comes
from the worst severity in the group; effort is the largest finding effort, raised one step when
more than five files are involved.

## CBOM

`toCBOM` emits CycloneDX 1.6 JSON: one `cryptographic-asset` component per distinct
(algorithm, primitive, threat), with `cryptoProperties` (`algorithm`, `protocol`, `certificate` or
`related-crypto-material`), `classicalSecurityLevel` per NIST SP 800-57 where the size is known,
`nistQuantumSecurityLevel` 0 for Shor-broken algorithms, and every location under
`evidence.occurrences` (path and line). Pass `pqSignals` in `meta` to include the post-quantum
assets already in use. The serial number is derived from the inputs, so the same scan gives the
same BOM. The output validates against the official `bom-1.6.schema.json`.

## Diff

`diffFindings(base, head)` matches on rule, path, algorithm and normalized snippet, not line
number, so moving code is not reported as new crypto. Matching is by count: adding a second copy of
an existing line shows up as one added finding.

## Limits

- It misses about half of the crypto in real code. On a held-out set of 23 open-source projects,
  rules 2026.12.21 found 146 of 281 labelled uses, and 163 of 166 scored findings were correct.
  Lists of algorithm names are the weakest part (14 of 69). A clean scan is not proof that a repo has
  no quantum-vulnerable crypto. Method and caveats: `docs/scanner-eval.md`.
- Static, line-oriented patterns. Calls split across many lines, keys passed through variables
  defined in other files, and algorithm names built at runtime are not resolved.
- RSA key usage (encryption or signing) is inferred from the same file; EC usage likewise.
- Library defaults are not modelled per version. For example, a server that never sets TLS groups
  is reported as classical with medium confidence because only OpenSSL 3.5+ offers
  X25519MLKEM768 by default.

## Tests

`npm test` in `app/` (Node 22). Fixtures in `app/test/fixtures/repo` cover JavaScript, TypeScript,
Python, Java, Go, C#, Ruby, PHP, Rust, C, Swift, shell, nginx, Apache, sshd, Terraform,
Kubernetes, manifests and real X.509 certificates (public only; private keys are generated at
test time).

## Limits and caps

- Each rule stops after 500 matches per file (200 for PQ signal rules). When that happens the
  result lists it in `meta.truncated` and the agent summary says the count is a lower bound.
- `tls-default-groups` (nginx or Apache sets protocols but no groups) is medium at most and low
  confidence: with OpenSSL 3.5+ the default group list already offers X25519MLKEM768, so the
  config alone cannot tell. The fix is to set the groups explicitly.
- OpenSSH `KexAlgorithms` with a leading `+`, `-` or `^` keeps the default list, so only a plain
  list without a PQ algorithm is reported as classical-only. `+` with a SHA-1 DH group is still
  reported as `ssh-weak-kex`.
- Static RSA key transport is only reported for full suite names (`AES256-SHA`,
  `TLS_RSA_WITH_...`, `kRSA`), never for OpenSSL aliases such as `AESGCM` or `AES256`, which also
  expand to ECDHE suites.
- In Go and Java, suite names in lookup tables, constant or enum definitions, comparisons and
  exclusion lists (`setExcludeCipherSuites`, `disabledCiphers`) are not reported. A Go package path
  counts as crypto use only in an import, not as a string elsewhere.
- Java `getInstance(NAME)` is resolved only when `NAME` is a `final String` or `val` literal in the
  same file. Algorithms held in other variables are not reported.
- A template or default suffix (`.dist`, `.default`, `.example`, `.j2`, `.erb`, ...) is dropped
  before the language is chosen, so `openssl.cnf.dist` is scanned as `openssl.cnf`.
- Whether an RSA or EC key is used for encryption or key exchange comes from algorithm-specific
  calls anywhere in the file (OAEP, `publicEncrypt`, `Cipher.getInstance("RSA/...")`, ECDH,
  `KeyAgreement`) or call-shaped hints within 600 characters of the key. Symmetric calls such as
  `Fernet(k).encrypt` or PBKDF2 `deriveKey` never count.
