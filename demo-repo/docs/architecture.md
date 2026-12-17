# Harbor Pay architecture

Harbor Pay is a small card-acquiring platform for marketplaces. Traffic enters
through nginx at the edge, then the api-gateway, which authenticates callers and
routes to internal services.

## Services

- **api-gateway** (TypeScript): public API, issues and checks service tokens.
- **payments-service** (Java, Spring Boot): payment intents, the card-token vault, merchant webhooks.
- **ledger** (Go): double-entry ledger with signed entries and a daily Merkle close.
- **fx-rates** (Go): currency quotes and nightly rate snapshots for partners.
- **notifications** (Python): receipts, partner SFTP drops, push payloads.

## Trust model

Historically every service used RSA for anything public-key related, because our
first HSM only supported RSA. Elliptic curve keys arrived with the ledger in 2023.
A quantum computer large enough to run Shor's algorithm would break both RSA and
elliptic curve cryptography, which is why the platform team started the
post-quantum migration with fx-rates (see docs/security/crypto-policy.md).

Nothing in this document configures cryptography; it only describes it.
