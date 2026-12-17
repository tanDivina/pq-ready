# Changelog

## 2026-09-18
- fx-rates: TLS now prefers the X25519MLKEM768 hybrid group; snapshot envelopes use ML-KEM-768 (PLAT-412).

## 2026-06-02
- payments-service: card vault wrap key raised from RSA 2048 to RSA 3072 (PAY-877).

## 2026-02-11
- api-gateway: service tokens moved from HS256 to RS256 so services no longer share a secret.
