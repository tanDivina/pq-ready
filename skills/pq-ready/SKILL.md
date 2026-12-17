---
name: pq-ready
description: Answer post-quantum readiness questions about Bitbucket repositories with the PQ Ready MCP tools (scan summary, findings, explanations, 3-wave migration plan, snippet check). Use when someone asks where their code uses RSA, ECDSA, ECDH, DH or DSA, how exposed they are to harvest-now-decrypt-later, what to fix first for post-quantum migration, or whether a code or config snippet is quantum-safe.
license: MIT
---

# PQ Ready: post-quantum readiness with MCP tools

PQ Ready is an Atlassian Forge app. It scans Bitbucket repositories for cryptography that quantum
computers will break, stores the results in the Jira site where it is installed, and turns them into a
migration plan. This skill tells an agent how to use its five MCP tools well.

## Connect

- Server URL: `https://mcp.atlassian.com/forge/<appId>` (the UUID part of the PQ Ready app id).
- A site or org admin must first turn on external MCP for the app: Atlassian Administration > Apps >
  Sites > your site > Connected apps > PQ Ready, then enable the tools.
- The client signs in with OAuth 2.1 and picks the site. Inside Rovo Studio, add the "PQ Ready" MCP
  tools to a custom agent instead; no URL is needed.
- Tools only see scans stored on that site. Scans start from the PQ Ready tab in a Jira project.

## Tools

All tools are read-only. Inputs are flat: strings, integers and booleans only.

| Tool (action key) | Use it for | Inputs |
|---|---|---|
| `pq-scan-summary` | First call for "how exposed / how ready are we" | `repo?` |
| `pq-list-findings` | Specific findings with filters | `repo?`, `severity?`, `primitive?`, `path?`, `hndl?`, `codeContext?`, `limit?` |
| `pq-explain-finding` | Why one finding matters and how to fix it | `findingId` (required), `repo?` |
| `pq-migration-plan` | "What do we fix first", sprint planning, roadmap | `repo?`, `wave?`, `limit?` |
| `pq-check-snippet` | A pasted code or config snippet | `code` (required), `language?`, `filename?` |

Input details:
- `repo`: `workspace/repo`, a bitbucket.org URL, or just the repo name when it is unique. Omit it to
  use the most recently scanned repo; the answer says which repo it used.
- `severity`: comma list of `critical`, `high`, `medium`, `low`, for example `critical,high`.
- `primitive`: comma list of `key-exchange`, `signature`, `encryption`, `hash`, `protocol`,
  `key-material`, `certificate`.
- `hndl`: `true` for findings exposed to harvest-now-decrypt-later only.
- `codeContext`: `production`, `test`, `vendor` or `docs`.
- `limit`: 1 to 100, default 20. `wave`: 1, 2 or 3.
- `findingId`: the id in square brackets in summary and findings output.

Every tool returns `{ text, data }`. `text` is short markdown you can quote. `data` holds the same
facts as structured fields (finding ids, paths, lines, severities, the score and its formula). If
`data.ok` is `false` or `data.found` is `false`, relay `text`: it says what to do next.

## Recipes

**"Where are we most exposed to harvest-now-decrypt-later?"**
1. `pq-list-findings` with `hndl: true`, `codeContext: production`, `severity: critical,high`.
2. Group the results by file or service and name the top 3.
3. Offer `pq-explain-finding` for the worst one.

**"What should we fix first this sprint?"**
1. `pq-migration-plan` with `wave: 1`.
2. Name the top 3 items with priority and effort. Wave 1 stops harvest-now-decrypt-later exposure in
   production, so it comes before signatures (wave 2) and hygiene (wave 3).
3. Mention that the PQ Ready project page can create the plan as Jira epics and issues.

**"How ready is repo X?"** `pq-scan-summary` with `repo`. Report the score with its formula, the
HNDL count and any post-quantum algorithms already in use.

**"Is this snippet safe?"** `pq-check-snippet` with `code` and, when known, `language` or `filename`
(for example `nginx.conf`). Nothing is stored. If the snippet contains a private key, tell the user to
treat it as leaked and rotate it.

## Ground rules

- Only report what the tools return. Do not invent findings, scores, counts, paths or dates.
- If no scan is stored, say so and point the user to the PQ Ready tab in their Jira project.
- Quote paths and line numbers exactly. Keep answers short: the answer first, then up to 5 bullets.
- Background you may state: Shor's algorithm breaks RSA, ECDSA, ECDH, DH and DSA; Grover's algorithm
  weakens symmetric keys and hashes. Replacements are ML-KEM (FIPS 203, often hybrid
  X25519MLKEM768 in TLS) for key exchange and ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures.
  NIST IR 8547 (final, 2026) deprecates quantum-vulnerable public-key algorithms
  after 2030 and disallows them after 2035.
- Never ask for, store or repeat tokens, passwords or private keys.
