# Cryptography policy (draft v0.3)

Owner: platform security. Status: under review.

## Approved today

- Symmetric: AES-256-GCM. AES-128 is tolerated for existing data only.
- Hashing: SHA-256 or SHA-384. SHA-1 and MD5 are not allowed for new code.
- Key exchange: TLS 1.3 with the hybrid group X25519MLKEM768 where both sides support it.

## Being phased out

- RSA and ECDSA signatures (including RS256 JWTs and SHA256withRSA webhooks).
- RSA key transport and finite-field Diffie-Hellman.
- 3DES, which only survives in the acquiring bank settlement file.

NIST IR 8547 (initial public draft, Nov 2024) proposes deprecating 112-bit
RSA and elliptic curve schemes after 2030 and disallowing them after 2035.
Replacements: ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) or
SLH-DSA (FIPS 205) for signatures.

## Migration status

| Area | Status |
|---|---|
| fx-rates TLS and snapshot envelopes | Migrated to ML-KEM-768 hybrid |
| Everything else | Not started |
