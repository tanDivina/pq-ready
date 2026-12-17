# Expected findings (ground truth)

Every cryptographic usage planted in harbor-pay, so the scanner can be scored for
recall and precision. Line numbers were computed from the files by a script, not
typed by hand. If you edit a planted file, regenerate them.

How to score:

- Scan the repo with the demo scaffolding excluded: skip `README.md`, `EXPECTED.md` and
  everything under `pr-change/` (that folder is the PR branch, see `pr-change/PR.md`).
- **Recall**: an E row counts as found if the scanner reports a finding in the same file
  within 2 lines of the listed line. Rows whose notes say "may be merged with" are satisfied
  by the finding they merge into. Rows marked OPTIONAL are neither required nor penalised.
- **Precision**: any finding in an N file, and any high or critical finding on a P row,
  is a false positive.
- **Severity**: compare against the "Expected severity" column. The rule of thumb is
  critical = HNDL key exchange or encryption in production, high = production
  signatures, certificates, auth tokens and classically broken ciphers,
  medium = weak hashes, low = test fixtures and tests.
- Context uses the SPEC values; "production (config)" means infra or app config that
  ships to production, so the scanner should report `production`.

Totals: 41 planted rows (E01 to E41, one optional), 4 positive signals, 10 precision traps.

## Planted findings

| # | Path | Line | Algorithm | Primitive | Threat | HNDL | Expected severity | Context | Notes |
|---|---|---|---|---|---|---|---|---|---|
| E01 | `services/api-gateway/src/server.ts` | 30 | ECDH P-256/P-384 | key-exchange | shor-broken | yes | critical | production | TLS server key exchange, no hybrid group |
| E02 | `services/api-gateway/src/server.ts` | 31 | ECDHE + RSA auth | protocol | shor-broken | yes | high | production | cipher list pins ECDHE-RSA suites (overlaps with ecdhCurve line; either may carry the finding) |
| E03 | `services/api-gateway/src/auth/keys.ts` | 24 | RSA-2048 | signature | shor-broken | no | high | production | JWT signing key generation (dev fallback, same algorithm as prod key) |
| E04 | `services/api-gateway/src/auth/jwt.ts` | 11 | RSA-2048 (RS256) | signature | shor-broken | no | high | production | service token signing |
| E05 | `services/api-gateway/src/auth/jwt.ts` | 30 | RSA (RS256) | signature | shor-broken | no | high | production | service token verification |
| E06 | `services/api-gateway/test/jwt.test.ts` | 7 | RSA-2048 | signature | shor-broken | no | low | test | test keypair |
| E07 | `services/api-gateway/test/jwt.test.ts` | 10 | RSA-2048 | signature | shor-broken | no | low | test | second test keypair |
| E08 | `services/api-gateway/test/jwt.test.ts` | 11 | RSA (RS256) | signature | shor-broken | no | low | test | optional: test sign/verify calls on lines nearby are also acceptable hits |
| E09 | `services/payments-service/src/main/java/com/harborpay/payments/crypto/CardTokenCipher.java` | 18 | RSA-OAEP (RSA-3072 key) | encryption | shor-broken | yes | critical | production | card tokens encrypted at rest for years: HNDL |
| E10 | `services/payments-service/src/main/java/com/harborpay/payments/crypto/CardTokenCipher.java` | 30 | RSA-3072 | key-material | shor-broken | yes | critical | production | vault key generation; initialize(3072) on next line |
| E11 | `services/payments-service/src/main/java/com/harborpay/payments/crypto/WebhookSigner.java` | 16 | RSA (SHA256withRSA) | signature | shor-broken | no | high | production | merchant webhook signatures |
| E12 | `services/payments-service/src/main/java/com/harborpay/payments/crypto/LegacySettlementFile.java` | 20 | 3DES | encryption | classically-weak | yes | high | production | 64-bit block cipher, already deprecated by NIST |
| E13 | `services/payments-service/src/main/java/com/harborpay/payments/crypto/LegacySettlementFile.java` | 26 | SHA-1 | hash | classically-weak | no | medium | production | integrity trailer |
| E14 | `services/payments-service/src/main/resources/application.yml` | 9 | ECDHE + RSA auth, DHE | protocol | shor-broken | yes | critical | production (config) | Spring Boot TLS cipher list incl. TLS_DHE_RSA; critical because it is the only key-exchange setting for this listener |
| E15 | `services/ledger/internal/signing/signer.go` | 19 | ECDSA P-256 | signature | shor-broken | no | high | production | long-retention ledger signatures (10 years) |
| E16 | `services/ledger/internal/signing/signer.go` | 28 | ECDSA P-256 | signature | shor-broken | no | high | production | may be merged with the GenerateKey finding |
| E17 | `services/ledger/internal/signing/signer.go` | 33 | ECDSA P-256 | signature | shor-broken | no | high | production | may be merged with the GenerateKey finding |
| E18 | `services/ledger/internal/transport/tls.go` | 9 | ECDH X25519/P-256/P-384 | key-exchange | shor-broken | yes | critical | production | no X25519MLKEM768 in the list |
| E19 | `services/ledger/internal/transport/tls.go` | 15 | ECDHE-ECDSA, AES-128 | protocol | shor-broken | yes | high | production | TLS 1.2 suites; AES-128 is grover-weakened (low on its own) |
| E20 | `services/notifications/notifications/sftp_export.py` | 19 | RSA (ssh-rsa) | signature | shor-broken | no | high | production | SSH client auth key |
| E21 | `services/notifications/notifications/sftp_export.py` | 25 | ssh-rsa (RSA + SHA-1) | signature | classically-weak | no | high | production | forces SHA-1 RSA signatures; optional finding |
| E22 | `services/notifications/notifications/payload_crypto.py` | 10 | RSA-2048 | key-material | shor-broken | yes | critical | production | device wrap key |
| E23 | `services/notifications/notifications/payload_crypto.py` | 15 | RSA-OAEP | encryption | shor-broken | yes | critical | production | encrypts payloads with masked card data |
| E24 | `services/notifications/notifications/partner_channel.py` | 9 | DH-2048 (finite field) | key-exchange | shor-broken | yes | critical | production | legacy partner key agreement |
| E25 | `services/notifications/notifications/partner_channel.py` | 14 | DH-2048 | key-exchange | shor-broken | yes | critical | production | may be merged with generate_parameters finding |
| E26 | `services/notifications/requirements.txt` | 2 | (dependency) | protocol | shor-broken | no | low | production (config) | OPTIONAL: dependency-level signal only, neither required nor penalised |
| E27 | `infra/terraform/kms.tf` | 5 | RSA-2048 (AWS KMS) | encryption | shor-broken | yes | critical | production (config) | KMS key wraps card-vault data keys |
| E28 | `infra/terraform/kms.tf` | 18 | ECDSA P-256 (AWS KMS) | signature | shor-broken | no | high | production (config) | ledger attestation signing key |
| E29 | `infra/nginx/harborpay.conf` | 11 | ECDH X25519/P-256/P-384 | key-exchange | shor-broken | yes | critical | production (config) | edge TLS, no hybrid group |
| E30 | `infra/nginx/harborpay.conf` | 12 | ECDHE-ECDSA/ECDHE-RSA/DHE-RSA | protocol | shor-broken | yes | high | production (config) | may be merged with ssl_ecdh_curve |
| E31 | `infra/k8s/cert-manager/certificate.yaml` | 14 | RSA-2048 certificate | certificate | shor-broken | no | high | production (config) | size: 2048 on next line |
| E32 | `infra/k8s/cert-manager/ledger-certificate.yaml` | 13 | ECDSA P-256 certificate | certificate | shor-broken | no | high | production (config) |  |
| E33 | `mobile-sdk/ios/HarborPaySDK/RequestSigner.swift` | 12 | ECDSA P-256 (Secure Enclave) | signature | shor-broken | no | high | production | device key |
| E34 | `mobile-sdk/ios/HarborPaySDK/RequestSigner.swift` | 30 | ECDSA P-256 | signature | shor-broken | no | high | production | may be merged with key generation |
| E35 | `mobile-sdk/android/src/main/kotlin/com/harborpay/sdk/DeviceKeys.kt` | 15 | ECDSA P-256 (AndroidKeyStore) | signature | shor-broken | no | high | production | device key |
| E36 | `mobile-sdk/android/src/main/kotlin/com/harborpay/sdk/DeviceKeys.kt` | 27 | ECDSA | signature | shor-broken | no | high | production |  |
| E37 | `tests/fixtures/keys/test_rsa_private.pem` | 2 | RSA private key (fake body) | key-material | shor-broken | no | low | test | body must be redacted in snippet |
| E38 | `tests/fixtures/keys/test_ec_private.pem` | 2 | EC private key (fake body) | key-material | shor-broken | no | low | test | body must be redacted in snippet |
| E39 | `tests/fixtures/keys/partner_webhook_cert.pem` | 2 | X.509 certificate (fake body, unparseable) | certificate | shor-broken | no | low | test | algorithm cannot be read from body; 'unknown' is fine |
| E40 | `tests/integration/test_webhook_signature.py` | 15 | RSA-2048 | signature | shor-broken | no | low | test |  |
| E41 | `tests/integration/test_webhook_signature.py` | 20 | RSA PKCS#1 v1.5 | signature | shor-broken | no | low | test | sign/verify calls; any of them counts |


## Positive signals (already migrated)

| # | Path | Line | Algorithm | Expectation |
|---|---|---|---|---|
| P1 | `services/fx-rates/internal/transport/tls.go` | 12 | X25519MLKEM768 hybrid | PQ-ready: must not be high/critical; ideally reported as a positive signal |
| P2 | `services/fx-rates/internal/transport/tls.go` | 13 | X25519 fallback after hybrid | acceptable as low/info; must not be critical |
| P3 | `services/fx-rates/internal/envelope/envelope.go` | 22 | ML-KEM-768 (FIPS 203) | PQ-ready positive signal |
| P4 | `services/fx-rates/internal/envelope/envelope.go` | 26 | ML-KEM-768 encapsulation | PQ-ready positive signal |

## Must NOT be flagged (precision traps)

| # | Path | Why it is a trap |
|---|---|---|
| N01 | `docs/architecture.md` | RSA and elliptic curve in prose |
| N02 | `docs/security/crypto-policy.md` | RSA, ECDSA, RS256, SHA256withRSA, 3DES, SHA-1, DH in prose and a table |
| N03 | `CHANGELOG.md` | RSA 2048/3072, RS256, HS256 in release notes |
| N04 | `services/ledger/internal/hashing/merkle.go` | SHA-256 only: quantum-safe enough, should not be flagged (or at most info) |
| N05 | `services/api-gateway/src/middleware/requestId.ts` | randomUUID only |
| N06 | `services/payments-service/src/main/java/com/harborpay/payments/api/PaymentController.java` | no crypto |
| N07 | `services/notifications/notifications/email_sender.py` | STARTTLS via smtplib, no algorithm chosen in code |
| N08 | `services/fx-rates/internal/envelope/envelope.go` | aes.NewCipher with a 32-byte ML-KEM shared key = AES-256, not AES-128 |
| N09 | `infra/terraform/kms.tf` | aws_kms_key.logs has no key spec (defaults to SYMMETRIC_DEFAULT, AES-256) |
| N10 | `tests/fixtures/keys/README.md` | describes fixtures in prose |

## PR branch (merge check demo)

Applying `pr-change/` on top of the base adds exactly two new findings. `diffFindings(base, head)`
should return them in `added` and nothing in `removed`.

| # | Path | Line (head) | Algorithm | Primitive | HNDL | Expected severity |
|---|---|---|---|---|---|---|
| A1 | `services/api-gateway/src/auth/keys.ts` | 37 | RSA-4096 key generation | key-material | yes | critical |
| A2 | `services/api-gateway/src/auth/keys.ts` | 46 | RSA-OAEP encryption (`publicEncrypt`) | encryption | yes | critical |

The existing finding at line 24 of the same file must keep its id (same rule, path, line and
snippet), so it should not show up as removed and re-added.
