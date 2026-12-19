# PQ Ready: Atlassian Marketplace listing (draft)

Paste-ready fields for a free Jira Cloud (Forge) listing. Drafted Dec 18 2026 from `app/manifest.yml`,
`app/src`, `docs/DEVPOST.md`, `docs/scanner-eval.md` and the live privacy page. Character counts are
in brackets after each field and were measured with a script, not estimated.

Limits used (checked Dec 18 2026 on developer.atlassian.com, "Building your presence on Marketplace"
and "Marketplace app listing principles"):

| Field | Limit |
|---|---|
| App name | 60 characters; must not contain "Atlassian", "plugin", "beta", "add-on" or "app"; should not start with an Atlassian product name |
| Tagline | 130 characters |
| Summary (legacy field) | 250 characters |
| More details | 1000 characters |
| Highlights | exactly 3; title 50 characters, summary 220 characters, screenshot 1840 x 900 (or 920 x 450), cropped 580 x 330, caption 220 characters |
| Logo | 144 x 144 PNG/JPG, transparent or chiclet background, no Atlassian product logos |
| Banner | 1120 x 548 (or 560 x 274); include app name, partner name and a short line on what it does |
| Categories and keywords | up to 2 categories and up to 4 keywords (new categorization system) |

Note: "More details" is capped at **1000 characters**, not 1000 words. The long description below
is for the documentation page or the "Overview" tab if the form allows more; the field-ready version
is the short one.

---

## App name

**PQ Ready** [8]

Longer alternatives if Marketplace search needs the keywords in the name (Dorien decides):

- PQ Ready: Post-Quantum Crypto Scanner for Jira [46]
- PQ Ready: Post-Quantum Readiness for Jira [41]

## Tagline

Find the quantum-breakable crypto in your Bitbucket repos and plan the fix as Jira issues. [90]

## Summary

Scan Bitbucket repos for RSA, ECDSA, ECDH and other crypto that quantum computers will break. Get
a readiness score, harvest-now-decrypt-later exposure and a 3-wave migration plan written into
Jira. Ask the Rovo agent what to fix first. [236]

## Highlights

### Highlight 1

- **Title:** See your quantum exposure in one score [38]
- **Summary:** Scan a Bitbucket repo from a Jira project tab. Get a 0 to 100 readiness score with its formula shown, the harvest-now-decrypt-later count and the most severe findings, each linked to its exact line. [198]
- **Screenshot:** `img/highlight-1-overview-1840x900.png`
- **Cropped:** `img/highlight-1-overview-cropped-580x330.png`
- **Caption:** The Overview tab after a scan of the harbor-pay demo repo: 32 / 100, High exposure, 41 findings, 11 exposed to harvest now, decrypt later. [138]

### Highlight 2

- **Title:** Turn the migration plan into Jira issues [40]
- **Summary:** Three waves, starting with what attackers can record today. Preview every issue, then create one epic per wave and one task per change, as you. Running it again updates instead of duplicating. [192]
- **Screenshot:** `img/highlight-2-jira-issues-1840x900.png`
- **Cropped:** `img/highlight-2-jira-issues-cropped-580x330.png`
- **Caption:** The preview before "Create 26 issues": 3 epics, one per wave, and one task per change, each with the fix. [105]

### Highlight 3

- **Title:** Ask Rovo, or any MCP client, what to fix first [46]
- **Summary:** The PQ Ready Rovo agent answers from your stored scan with five read-only actions: summary, findings, explain, plan and snippet check. The same five tools are on Atlassian's MCP server. [185]
- **Screenshot:** `img/highlight-3-rovo-1840x900.png`
- **Cropped:** `img/highlight-3-rovo-cropped-580x330.png`
- **Caption:** Left: the PQ Ready agent in Rovo chat answering "What should we fix first this sprint?". Right: the same tools listed in MCP Inspector. [135]

Additional screenshots (up to 5 per highlight) can reuse the gallery captures, but those are
1500 x 1000; they would need a 1840 x 900 render with `render.mjs` first (PR guard, finding detail
and snippet check are the best candidates).

## More details (field version, max 1000 characters)

NIST IR 8547 (final, October 2026) says NIST will deprecate quantum-vulnerable public-key cryptography after 2030 and disallow it after 2035. Data encrypted today can be recorded now and decrypted later.

PQ Ready finds that crypto in your code. From a Jira project tab, scan a Bitbucket repository: it finds RSA, ECDSA, ECDH, DH, DSA and weak crypto across 13+ languages and config formats, scores readiness from 0 to 100, marks what harvest-now-decrypt-later exposes, and names the replacement, such as ML-KEM or ML-DSA.

Then it writes a 3-wave migration plan into Jira as epics and tasks, checks pull requests for new vulnerable crypto, checks pasted snippets in memory and exports a CycloneDX 1.6 CBOM. A Rovo agent and MCP tools answer "what do we fix first?" from your own scan.

The app runs on Atlassian Forge. Its only outside hosts are api.bitbucket.org and bitbucket.org. Repository code is not stored, only findings with key material redacted. [956]

## Full description (long form)

**The problem.** Quantum computers large enough to run Shor's algorithm will break RSA, ECDSA,
ECDH, DH and DSA: the public-key crypto behind TLS, JWTs, code signing and key wrapping in almost
every codebase. NIST's final transition report, NIST IR 8547 (October 2026), says NIST "will
deprecate quantum-vulnerable public-key cryptography after 2030 and disallow its use under NIST
standards and guidelines after 2035," and tells organizations to begin "with cryptographic
inventories, migration planning, and early deployments." The risk has already started: anything
encrypted today can be recorded today and decrypted once that machine exists (harvest now, decrypt
later). Most teams do not know where their RSA lives, and "migrate to post-quantum" is not a ticket
anyone can pick up.

**What PQ Ready does.** From the PQ Ready tab in any Jira project:

- **Scan a Bitbucket repository.** Type `workspace/repository`. The scan runs in a Forge queue
  worker, downloads the commit as one archive (or walks the file tree if that fails) and lists every
  skipped file and why. Public repositories need no setup; for private ones a Jira admin saves a
  read-only Bitbucket token once.
- **Find the crypto quantum computers will break** in TypeScript and JavaScript, Java and Kotlin,
  Go, Python, C#, Ruby, PHP, Rust, C and C++, Swift, shell, and config: nginx and Apache TLS,
  Spring, sshd, OpenSSL, Terraform and CloudFormation KMS keys, Kubernetes cert-manager, and PEM
  and SSH keys (algorithm and size read from the key, key bodies never shown or stored).
- **Explain each finding:** broken by Shor's algorithm, weakened by Grover's algorithm, or weak
  today; whether it is exposed to harvest now, decrypt later; production, test, vendor or docs
  code; and the replacement, such as hybrid X25519MLKEM768 for TLS, ML-KEM (FIPS 203) for key
  exchange, or ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) for signatures.
- **Score readiness from 0 to 100** with a verdict (High exposure, Migration needed, Mostly ready or
  Ready) and the formula shown with this scan's numbers. The weights are a product choice, not a
  published standard, and the page says so. Post-quantum algorithms already in production raise the
  score and never hide findings.
- **Write the migration plan into Jira.** Wave 1 stops harvest-now-decrypt-later exposure in
  production, wave 2 covers signatures, certificates and tokens, wave 3 covers hashes, tests and
  hygiene. Preview every issue, then create one epic per wave and one task per change, as the user
  who clicks. After a new scan, running it again updates those issues instead of duplicating them.
- **Guard pull requests.** Enter a pull request number: PQ Ready checks only the files it changes
  and reports new quantum-vulnerable crypto at high or critical severity in production code as
  "Would block the merge". Moved code does not count as new. The check runs on demand.
- **Check a snippet.** Paste code or config and get each finding with its fix. It is scanned in
  memory and not stored.
- **Export a CBOM** (CycloneDX 1.6 cryptography bill of materials) for security or compliance.
- **See a portfolio** of every scanned repository on a Jira global page.

**Rovo agent and MCP.** The PQ Ready Rovo agent answers questions such as "What should we fix first
this sprint?" from your stored scan, using five read-only actions: scan summary, list findings,
explain finding, migration plan and check snippet. The same five actions are exposed as tools
through Atlassian's MCP server (`rovo:mcp`), so outside agents and MCP clients can use them with no
extra server. The agent only reports what the tools return and never invents findings.

**Where your data lives.** PQ Ready runs on Atlassian Forge with no servers of its own. It reads
code from api.bitbucket.org and bitbucket.org, the only outside hosts it can contact. Repository code
is read inside Forge and not stored: only findings (file paths, line numbers, algorithms, severities
and short excerpts with key material redacted), the plan built from them and the mapping to the Jira
issues it created are kept in Forge storage on your site. A Jira admin can delete all stored results
from PQ Ready settings.

**How accurate it is.** 40 of 40 planted issues found, 0 of 10 traps flagged on a test repo we wrote
ourselves: a regression gate, not an industry benchmark. A hand-labelled run on real open-source
repositories is the next check.

**Free.** PQ Ready is free. Source code: https://github.com/tanDivina/pq-ready

[Word count of this long form: 723 words.]

## Categories and keywords

New categorization system: up to 2 categories, up to 4 keywords.

- **Category 1: Security and compliance** (finds vulnerable cryptography, produces a CBOM inventory)
- **Category 2: Software development** (Bitbucket code scanning, pull request checks, Jira planning)
- **Keywords (pick 4):** Compliance, Encryption, Audit, Code review. Others to consider: CI/CD,
  Vulnerability scanning, Security (use whichever the form's keyword list offers; custom keywords can
  be requested through Atlassian's form).

Search terms to keep in the tagline, summary and description (Marketplace has no separate keyword
field for these): post-quantum, PQC, quantum-safe, cryptography inventory, CBOM, harvest now decrypt
later, NIST IR 8547, ML-KEM, ML-DSA, RSA, Bitbucket.

## Links

| Field | URL | Live status Dec 18 2026 |
|---|---|---|
| Website | https://pqready.hero-apps.com | 200 |
| Documentation | https://pqready.hero-apps.com/docs/ | live (checked Dec 19 2026)  |
| Privacy policy | https://pqready.hero-apps.com/privacy/ | live (checked Dec 19 2026) |
| Terms of use (EULA) | https://pqready.hero-apps.com/terms/ | live (checked Dec 19 2026) |
| Support | https://pqready.hero-apps.com/support/ | live (checked Dec 19 2026) |
| Source code | https://github.com/tanDivina/pq-ready | |

Use the `/privacy/`, `/terms/` and `/support/` URLs unless the site gets `.html` pages (or redirects)
before the listing is submitted. Re-run the check:

```sh
for p in / /docs/ /privacy/ /terms/ /support/ /privacy/ /terms/ /support/; do
  echo "$p $(curl -s -o /dev/null -w '%{http_code}' https://pqready.hero-apps.com$p)"; done
```

## Data security and privacy (draft answers)

Answers checked against `app/manifest.yml` and `app/src` on Dec 18 2026.

**Does the app store end-user data outside Atlassian?** No. The app has no servers of its own.
Everything it stores is in Forge hosted storage on the customer's Atlassian site.

**What data does the app store?**

- Scan results per repository: file paths, line numbers, algorithm names, severities, context
  (production, test, vendor, docs) and short code excerpts. Excerpts pass through a redaction step
  that replaces secret-looking assignments and long base64 strings with `[redacted]`; PEM keys and
  certificates are stored only as `[key body redacted]` or `[certificate body redacted]` with the
  algorithm, size or curve. (`app/src/scanner/util.js`, `app/src/scanner/scan.js`)
- Scan metadata: repository name, branch, commit hash, scan time, file counts, the list of skipped
  files (first 200, the rest counted per reason).
- The migration plan built from the findings, and the mapping from plan items to the Jira issue keys
  the app created (per repository and project).
- Scan job status, a short-lived lock record, and settings (for example whether a token is saved and
  when).
- Optional: one Bitbucket credential saved by a Jira admin for private repositories, in Forge secret
  storage (`kvs.setSecret`). If the admin chooses an Atlassian API token instead of a repository
  access token, the email address of the token's account is stored with it, because Bitbucket needs
  it for that token type. (`app/src/forge/service.js`)
- Repository code is not stored. Snippets pasted into "Check a snippet" or the Rovo agent are
  scanned in memory and not stored.
- The app does not store names or account IDs of Jira users.

**Where is the data stored?** In Forge hosted storage (Key-Value Store and secret storage) on the
customer's Atlassian site. Atlassian states Forge hosted storage is data-residency enabled and
follows the location of the host product.

**Does the app send data outside Atlassian?** Only to Bitbucket Cloud: `api.bitbucket.org` and
`bitbucket.org`, the only egress declared in the manifest (`permissions.external.fetch.backend`).
Requests read repository archives, file trees, file contents and pull request diffstats, authenticated with the saved credential or anonymously for public repositories.

**Encryption.** Handled by Atlassian Forge: Forge hosted storage is encrypted at rest, and the
saved Bitbucket credential is kept in Forge secret storage. All requests to Bitbucket use HTTPS.

**Retention and deletion.**

- A new scan of a repository replaces the previous result.
- A Jira admin can delete all scans, plans and issue mappings at any time: PQ Ready settings,
  Delete stored results (settings are kept). The saved Bitbucket credential can be removed
  separately on the same page.
- On uninstall, Forge soft-deletes the app's hosted storage and keeps it for Atlassian's retention
  period (28 days per the Forge "Hosted storage data lifecycle" page), after which it is deleted. A
  reinstall does not restore it automatically.
- Jira issues the app created stay in the project; they are ordinary Jira issues.

**Third parties.** No data is shared with or sold to any third party. The developer (Divina
Endeavors LLC) does not receive customer code, findings or plans.

**Analytics and tracking.** None. The app has no analytics, tracking or cookies; its only runtime
dependencies are Atlassian Forge packages and React (`app/package.json`).

**Logging.** When a scan or a resolver call fails, the app writes one error line to Forge logs with
the repository name or function name and the error message. Atlassian gives the developer access to
these logs; a site admin can turn that access off in Atlassian Administration.

**Who acts in Jira?** Issues and epics are created and updated with `requestJira` as the user who
clicks, with that user's Jira permissions (`api.asUser()`). Settings and Delete stored results
require Jira admin permission (checked with `/rest/api/3/mypermissions`).

**Scopes (from `app/manifest.yml`) and why each is needed:**

| Scope | Why |
|---|---|
| `read:jira-work` | Read the project's issue types and create-fields, search for issues the app created earlier (so a second run updates instead of duplicating), and check the user's admin permission. |
| `write:jira-work` | Create and update the migration plan's epics and tasks, as the user who clicks. |
| `storage:app` | Store scan results, the plan, the Jira issue mapping, settings and the optional Bitbucket credential in Forge storage. |
| `read:chat:rovo` | Lets the five PQ Ready actions be used by Rovo agents, including agents customers build in Rovo Studio. |
| External fetch: `api.bitbucket.org`, `bitbucket.org` | Read the Bitbucket repositories and pull requests the user asks to scan. No other host is allowed. |

**Runs on Atlassian:** not eligible, because of the Bitbucket egress.

---

## Decisions for Dorien

1. **Marketplace app ID.** DEVPOST "What's next" plans the listing "under a separate app ID once
   the free version is stable". Decide whether to list the Codegeist app ID
   (`f6c777ac-784a-4c6e-aab2-3e662d5aeb27`) or register a new one.
2. **Link URLs.** `/docs/`, `/privacy/`, `/terms/`, `/support/` all return 404
   today; the live pages are `/privacy/`, `/terms/`, `/support/` and there is no docs page. Either
   add the pages (or redirects) in `site/`, or paste the slash URLs.
3. **Privacy page mismatches with the code** (worth fixing in `site/privacy/` before listing):
   - It says "PQ Ready does not write log lines of its own". The app does write one error line on a
     failed scan or call (`app/src/forge/scan-job.js:65`, `app/src/forge/service.js:312`),
     including the repository name.
   - It says the app does not store email addresses. With the "Atlassian API token" option, the
     token's email address is stored in Forge secret storage with the token
     (`app/src/forge/service.js:262`).
4. **App name:** plain "PQ Ready", or a longer name with search terms (options above).
5. **Partner name on the banner** is "Divina Endeavors LLC" (from the privacy page). Change
   `assets.json` and re-render if the Marketplace partner profile uses another name.

## Regenerate the images

```sh
CHROME="$(cat ~/.local/video-tools/CHROME_PATH)" $HOME/.local/node24/bin/node docs/marketplace/render.mjs
```

Copy and crops live in `assets.json`; layout and the PQ mark in `template.html`. Captures are read
from `docs/gallery/raw/`.
