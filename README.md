# PQ Ready

A Jira app on Atlassian Forge that finds the cryptography in your Bitbucket repos that quantum
computers will break, and turns it into a migration plan in Jira. Built for Atlassian Codegeist 2026
(category: Apps for Software Teams).

Try it: https://pqready.hero-apps.com

Shor's algorithm breaks RSA, ECDSA, ECDH, DH and DSA. NIST IR 8547 (final, October 2026) deprecates
these after 2030 and disallows them after 2035, and data encrypted today can be
harvested now and decrypted later. PQ Ready inventories where that crypto lives, scores the risk,
and points each finding at its replacement: ML-KEM (FIPS 203), ML-DSA (FIPS 204) or SLH-DSA
(FIPS 205).

## What it does

- **Scan a Bitbucket repo** from the PQ Ready tab of a Jira project. The scan runs in a Forge queue
  worker, downloads the commit as one archive (or walks the file tree if that fails) and lists every
  skipped file.
- **Dashboard**: readiness score 0 to 100 with its formula filled in from the scan's own numbers,
  severity and primitive charts, harvest-now-decrypt-later (HNDL) count, post-quantum algorithms
  already in use, top risks, and a findings table with `file:line` links to the exact commit.
- **Migration plan in Jira**: one epic per wave and one issue per plan item, created as the clicking
  user. Re-runs update instead of duplicating.
- **PR guard**: checks a pull request's changed files and blocks new Shor-broken crypto at high or
  critical severity in production code.
- **CBOM export** (CycloneDX 1.6), a snippet checker, a portfolio page and admin settings.
- **Rovo agent "PQ Ready"** with six actions: five read-only (scan summary, list findings,
  explain finding, migration plan, check snippet) and one that creates Jira issues after you confirm. The
  five read-only actions are also exposed to outside AI clients through a
  `rovo:mcp` server. `skills/pq-ready/SKILL.md` tells third-party agents how to use them.

The UI is UI Kit (`render: native`). There is no sample mode: every number comes from a real scan.

## Layout

| Path | What it is |
|---|---|
| `app/manifest.yml` | Forge manifest: Jira project page, global page, admin page, queue consumer, Rovo agent, 6 actions, `rovo:mcp`. |
| `app/src/scanner/` | Scanner engine. Pure ESM JavaScript, no Forge imports. Crypto inventory over 13+ languages and config formats, PEM parsing with redaction, readiness score, 3-wave plan, CBOM, PR finding diff. See `app/src/scanner/README.md`. |
| `app/src/rovo/` | The five agent tools (`index.js`) and their Forge action handlers (`forge.js`). |
| `app/src/forge/` | Resolver, scan worker, Bitbucket client, Jira issue sync, PR guard, KVS storage. |
| `app/src/frontend/index.jsx` | UI Kit frontend shared by the three pages. |
| `app/test/` | `node --test` suites. |
| `app/scripts/` | `eval-demo.js` (scanner vs answer key), `smoke.js` (whole app against mocked Forge), `forge-offline-check.mjs` (Forge CLI checks without login). |
| `demo-repo/` | "harbor-pay", an invented payments monorepo with planted crypto, an answer key (`EXPECTED.md`) and a pull request change (`pr-change/`). Its PEM files are fake. |
| `docs/` | Architecture, scanner eval, research notes, Rovo manifest fragment, gallery renderer. |
| `site/` | The landing page at pqready.hero-apps.com. |

## Run it locally

Needs Node 22 or newer.

```sh
cd app
npm install
npm test                         # unit and integration tests
node scripts/eval-demo.js        # recall, precision and PR diff on demo-repo (self-authored set)
node scripts/smoke.js            # full resolver flow on demo-repo with Bitbucket, Jira, KVS and queue mocked
node scripts/smoke.js --tree     # same, without the archive download
npm run check:forge              # Forge manifest validation, client-side lint and bundling, no login
```

`npm run check:forge` needs the Forge CLI (`npm i -g @forge/cli`). It calls the CLI's own manifest
validator, client-side linters and bundlers, uploads nothing, and works even where the `forge`
command itself refuses to start (Forge CLI 16 needs Node 22.23.4 or newer, or Node 24).

## Deploy your own copy

```sh
cd app
forge login
forge register                   # gives your copy its own app.id in manifest.yml
forge lint                       # adds the server-side rules
forge variables set PQ_DEMO_REPO <workspace>/<repo>
forge variables set --encrypt BB_DEMO_TOKEN <read-only repository access token>
forge deploy
forge install                    # Jira site; then share the installation link for judging
```

`BB_DEMO_TOKEN` is only used for the demo repo. Other repos use the optional Bitbucket repository,
project or workspace access token (read-only, `repository:read`) a Jira admin saves on the settings page
(stored with Forge secret storage), or are read anonymously if public. The app never asks for Atlassian
account passwords or personal API tokens.

## How the score works

The readiness score formula and its weights are in `app/src/scanner/README.md`, and the dashboard
shows the formula with each scan's numbers. The weights are a product choice, not a published
standard.

## How accurate it is

The scanner still misses about half of the crypto in real code. On 23 open-source projects that were
not used to tune the rules, rules 2026.12.21 found 146 of 281 labelled uses (52%). What it reports is
usually right: 163 of 166 scored findings were correct, with 18 ambiguous findings left out. Treat a
scan as a starting inventory, not as proof that a repo is clean.

The labels were made by an AI agent without an independent second labeller, and the projects were
picked because they use crypto, so false alarms on ordinary repos are not measured. On harbor-pay, the
demo repo we wrote ourselves, it finds 40 of 40 planted uses; that is a regression check, not evidence
of accuracy. Method, table and limits: `docs/scanner-eval.md`.

## Status

Deployed to production on Atlassian Forge and installable from the Atlassian installation link on
https://pqready.hero-apps.com. `docs/ARCHITECTURE.md` records the design decisions and what the
first deploys confirmed.
