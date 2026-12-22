# PQ Ready: Codegeist 2026 entry (working name)

Deadline: Tue Dec 22 2026, 12:00 PT (Devpost: codegeist2026.devpost.com). Today: Dec 10.
Owner: Dorien (solo). Must run on Atlassian Forge, installable via an installation link by judges.

## Pitch
Quantum computers will break RSA, ECDSA, ECDH, DH and DSA (Shor). NIST IR 8547 (final, Oct 2026) deprecates
these by 2030 and disallow by 2035; data encrypted today can be harvested now and decrypted later.
Teams have no inventory of where this crypto lives. PQ Ready scans Bitbucket repos, builds a cryptographic
inventory (CycloneDX CBOM), scores risk, and turns it into a prioritized migration plan in Jira
(epic per wave, issue per finding cluster), with an on-demand PR check that reports NEW
quantum-vulnerable crypto a pull request adds (a Bitbucket merge check is planned, not built). A Rovo agent answers "where are we exposed and what do we fix first?".

Category: Apps for Software Teams. Bonus targets: Rovo agent (rovo:agent + rovo:action), Atlassian MCP
(rovo:mcp), maybe Marketplace listing later.

Judging (20% each): tech implementation (non-trivial, not one hardcoded path), design (coherent product),
impact (credible case), innovation, presentation (video < 5 min).

## Layout (single Forge app)
app/                      Forge app root (manifest.yml, package.json, src/, static/ if Custom UI)
app/src/scanner/          PURE JS (ESM), zero Forge imports, unit-tested with `node --test`
app/src/scanner/index.js  public API below
app/test/                 node --test tests + fixtures
demo-repo/                realistic sample codebase with real-world crypto usage to scan in the demo
docs/                     research, architecture, submission text, video script, DORIEN_STEPS.md

Language: JavaScript (ESM) with JSDoc types. Node 22 (Forge runtime nodejs22.x).

## Scanner contract (app/src/scanner/index.js)
scanFiles(files: {path: string, content: string}[], opts?: {repo?: string, commit?: string})
  -> { findings: Finding[], summary: Summary, scannedFiles: number, skippedFiles: number }

Finding = {
  id: string,               // stable hash of ruleId+path+line+snippet
  ruleId: string,           // e.g. "rsa-keygen", "ecdsa-sign", "tls-legacy-kex", "jwt-rs256"
  path: string, line: number, snippet: string,   // snippet trimmed to 200 chars, never secrets (redact key bodies)
  language: string,         // js, ts, py, java, go, cs, rb, php, config, pem, ...
  algorithm: string,        // "RSA-2048", "ECDSA P-256", "ECDH", "DH", "DSA", "3DES", "SHA-1", "AES-128", ...
  primitive: "key-exchange"|"signature"|"encryption"|"hash"|"protocol"|"key-material"|"certificate",
  threat: "shor-broken"|"grover-weakened"|"classically-weak",
  hndl: boolean,            // harvest-now-decrypt-later exposure (confidentiality of data in transit/at rest)
  severity: "critical"|"high"|"medium"|"low",
  confidence: "high"|"medium"|"low",
  context: "production"|"test"|"vendor"|"docs",   // from path heuristics
  recommendation: { replaceWith: string, hybrid?: string, notes: string, references: string[] },
  effort: "S"|"M"|"L"
}
Summary = { total, bySeverity, byPrimitive, byAlgorithm, hndlCount, readinessScore /*0-100*/, topRisks: string[] }

buildMigrationPlan(findings, opts?) -> { waves: Wave[] }
  Wave = { wave: 1|2|3, title, rationale, items: PlanItem[] }
  PlanItem = { key /*stable*/, title, description /*markdown*/, findingIds: string[], priority: "Highest"|"High"|"Medium"|"Low", effort, labels: string[] }
  Wave 1 = HNDL key exchange / encryption in production; Wave 2 = signatures, certs, auth tokens; Wave 3 = hashes, tests, hygiene.
  Group findings so one PlanItem = one actionable change (e.g. "Move TLS config in api-gateway to hybrid X25519MLKEM768").

toCBOM(findings, meta) -> CycloneDX 1.6 JSON object with cryptographic-asset components.
diffFindings(baseFindings, headFindings) -> { added, removed }   // used by the PR check (and a planned merge check)

Recommendations reference FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), NIST IR 8547, CNSA 2.0.
No fabricated numbers anywhere: every stat in UI or copy must be sourced.

## House rules (Dorien)
- No em dashes in any user-facing copy, README, or UI text.
- No stock icon sets or emoji in UI; custom SVG marks only.
- Never write secrets into code. No .env committed.
- Honest metrics: readiness score formula documented and shown; no fake data presented as real.

## Contract notes

Scanner (app/src/scanner), added Dec 10. All changes are additive; every contract field is unchanged.
- `scanFiles` result also returns `pqSignals: {ruleId, path, line, algorithm, snippet, context, language}[]` (post-quantum algorithms already in use; never in `findings` because `threat` has no "good" value), `skipped: {path, reason}[]`, and `meta: {repo, commit, rulesVersion}`.
- `Summary` also returns `scoreDetails: {risk, base, pqBonus, pqAlgorithms}` so the UI can show how `readinessScore` was computed. Formula: app/src/scanner/README.md.
- `toCBOM(findings, meta)` accepts optional `meta.pqSignals` (pass `scan.pqSignals`) to list PQ assets in the CBOM, plus `meta.timestamp` and `meta.toolVersion`.
- `diffFindings` matches on ruleId + path + algorithm + normalized snippet (not line), counted as a multiset, so moved code is not "new".
- Test command for Node 22 is `node --test "test/*.test.js"` (Node 22 does not accept a bare directory).

## Contract notes (orchestrator, Dec 10 evening)
- TARGET IS CODEGEIST. Dorien asked for TWO separate teams on Dec 10: this repo is the Atlassian Codegeist
  entry; the Open Agentic Web Challenge entry is a different project in ~/Projects/pq-agent-trust.
  A first team run wrongly retargeted this repo to OAW; that was reverted. Do not retarget again.
- Agent tools live in app/src/rovo/ (TOOLS + TOOL_SCHEMAS, storage injected via ctx.store, keys in DEFAULT_KEYS,
  writers APPEND repo ids to `pq:scans:index`). Forge resolvers, Rovo actions and rovo:mcp wrap these.
- Scanner review fixes from commit c974987 are kept (PQ private keys = leaked secret, local usage hints,
  negation-aware PQ signals, rename-tolerant diff, block comments, stricter eval).
- LICENSE (MIT) kept; harmless for Codegeist.

## Contract notes (integrator, Dec 10 night)
- Forge CLI 16.1.0 (@forge/manifest 13.10.0) rejects `app.rovo` ("app should NOT have additional property
  'rovo'"), although the docs require it for rovo:mcp apps from Jan 5 2027. It is commented out in
  app/manifest.yml; re-enable it once `npm run check:forge` accepts it, before Jan 5 2027.
- Action descriptions must be at most 255 characters (schema rule). Two were shortened in manifest and fragment.
- Egress uses the object form (`- address: api.bitbucket.org`); plain strings are a deprecation warning.
- `npm run check:forge` (app/scripts/forge-offline-check.mjs) runs the CLI's manifest validator, client-side
  linters and both bundlers without login. ESM handlers and the UI Kit resource bundle cleanly (U3 settled
  locally; the deploy still has to confirm the runtime).
- Teammate contract notes from the app build: extra resolvers `checkPullRequest`, `getSettings`; job record
  fields `phase`, `queuedAt`, `method`, `findings`, `score`; Jira mapping key also stores `hashes` and `commit`;
  issues carry labels `pq-repo-<ws>-<slug>`, the plan item key and `pq-epic-wave-N`; plain Forge variable
  `PQ_DEMO_REPO`. The listFindings action input is `codeContext`, not `context`.

## Contract notes (scanner rules 2026.12.21)
- No contract field changed. `meta.rulesVersion` is `2026.12.21`. Finding counts and scores can differ from
  scans made with rules 2026.12.10, so rescan before comparing two scans.
- Accuracy on real code, method and limits: docs/scanner-eval.md.

## Contract notes (fix agent, Dec 10 late)
- Storage limits: every write goes through a 240 KiB check (`KVS_MAX_BYTES` in app/src/rovo/forge.js);
  `memoryBackend` rejects bigger values so tests fail where Forge would.
- Chunked records use versioned parts: `{key}:v{n}:part:{i}` (header field `partsVersion`), written
  parts first, header last, then the previous version's parts are deleted. Unversioned `{key}:part:{i}`
  is still read. Scan parts are `{findings, pqSignals}`; plan headers carry `planParts` and parts
  `{items: [{wave, item}]}`. `kvsStore` reassembles both, so UI and Rovo read the same data.
- Stored scans keep at most 200 `skipped` entries plus `skippedByReason` and `skippedListTruncated`.
- New keys: `pq:summary:{repoId}` (portfolio row: summary, pqProduction, meta) and `pq:lock:{name}`
  (Jira sync lock, 60 s).
- `syncPlanToJira` saves the mapping after each bulk create, never drops a mapping the search missed
  unless GET issue returns 404, and returns `partial` + `remaining` when it stops at its 18 s budget.
- Bitbucket client: retries 429 when Retry-After is 10 s or less (2 retries); the file-by-file fallback
  refuses anonymous scans over 50 requests and caps token scans at 500 requests.
- PR check: head files come from `pr.sourceRepo` (forks); head files it cannot read go to `unreadable`
  (also listed in `notChecked`) and turn a pass into a warn.
