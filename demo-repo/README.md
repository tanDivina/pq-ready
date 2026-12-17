# harbor-pay (demo repository)

Harbor Pay is an invented card-payments company. This monorepo is the sample
codebase that PQ Ready scans in the demo video. The code is written to look like
a real small fintech platform, with the kind of cryptography such a platform
really ships: RSA, ECDSA, ECDH, finite-field DH, 3DES and SHA-1, spread across
TypeScript, Java, Go, Python, Swift, Kotlin, Terraform, nginx and Kubernetes
config. One service (fx-rates) is already partly migrated to post-quantum key
exchange, so the scan has something good to report too.

Nothing here is a real company, product or brand. No file contains a real key:
the PEM files under `tests/fixtures/keys/` have real headers but their bodies are
base64 of a plain-text notice, and every key the code uses is either generated at
runtime or read from a path that does not exist in this repo.

## Layout

| Path | What it is |
|---|---|
| `services/api-gateway/` | Node 22 + TypeScript. HTTPS server, RS256 service tokens |
| `services/payments-service/` | Java 21, Spring Boot. RSA-OAEP card-token vault, SHA256withRSA webhooks, legacy 3DES settlement file |
| `services/ledger/` | Go. ECDSA P-256 entry signatures, TLS curve preferences |
| `services/fx-rates/` | Go 1.24. Already migrated: X25519MLKEM768 TLS and ML-KEM-768 envelopes |
| `services/notifications/` | Python. paramiko ssh-rsa SFTP, RSA-OAEP push payloads, DH partner channel |
| `infra/` | Terraform KMS keys, nginx edge TLS, cert-manager certificates |
| `mobile-sdk/` | iOS (Swift) and Android (Kotlin) device signing keys |
| `tests/` | Integration test and fake PEM fixtures |
| `docs/` | Architecture and crypto policy prose (should not be flagged) |
| `pr-change/` | The PR branch for the merge-check demo, see `pr-change/PR.md` |
| `EXPECTED.md` | Ground truth: every planted usage with path, line, algorithm and expected severity |

## Using it

Point the PQ Ready scanner at this folder with `README.md`, `EXPECTED.md` and
`pr-change/` excluded, then compare the findings against `EXPECTED.md`.
For the Bitbucket demo, push this folder (without `pr-change/`) as its own
repository and follow `pr-change/PR.md` to create the PR branch.
