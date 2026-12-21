# PQ Ready architecture (decision, Dec 10 2026)

Evidence and URLs: docs/research-notes.md. Uncertain points are marked **UNVERIFIED** and listed again at
the end with the spike that settles each one.

## Decision in one paragraph

Forge cannot give one app both `requestBitbucket` and Jira scopes (manifest validation rejects workspace
scopes next to site scopes; Bitbucket cross-product linking exists only in the Global Apps EAP). Judges test
on Forge demo sites that have Jira, Confluence, JSM and Rovo but no Bitbucket. So the judged entry is a
**Jira app** ("PQ Ready", app ID 1) that reads Bitbucket Cloud over HTTPS: public repos with no setup,
private repos with a read-only Bitbucket repository, project or workspace access token that a Jira admin
pastes once (stored with `kvs.setSecret`). The app never asks for Atlassian account passwords or personal
API tokens; a personal API token saved by an earlier version is removed automatically and the admin is asked
for a repository access token. It scans asynchronously, stores results in KVS, renders them with UI Kit, writes the
migration plan into Jira as epics and issues, and exposes everything to Rovo through an agent, actions and a
`rovo:mcp` server. A small **companion Bitbucket app** ("PQ Ready Guard", app ID 2, stretch) holds the merge
check and PR card, because those modules only exist in a Bitbucket installation. The Jira app is complete
without it.

## What a judge does after clicking the installation link

1. Installation screen: pick their demo site, product **Jira**, accept permissions (Jira read/write, app
   storage, Rovo, egress to `api.bitbucket.org` and `bitbucket.org`). Install.
2. Open any Jira project. Click the **PQ Ready** tab (project page). The repo field is prefilled with the
   public demo repo (`<dorien-workspace>/pq-ready-demo`, mirror of demo-repo/). Click **Scan**.
3. Progress shows while the queue consumer runs (seconds for the demo repo). Then: readiness score with its
   formula, charts by severity / primitive / algorithm, HNDL count, PQ algorithms already in use, findings
   table with file links to bitbucket.org, CBOM download.
4. **Migration plan** tab: 3 waves. Click **Create in this project**: preview, confirm, then 3 epics and one
   issue per plan item appear, with links. Running it again updates nothing twice (idempotent).
5. Open Rovo chat, pick the **PQ Ready** agent, use a conversation starter ("Where are we exposed and what
   do we fix first?").
6. Optional: Apps > Manage apps > **PQ Ready settings** to paste a Bitbucket repository access token and scan their own private
   repo. Optional: Rovo Studio custom agent with the PQ Ready MCP tools.
7. Optional (needs a Bitbucket workspace they admin): second installation link for PQ Ready Guard, enable
   "Custom merge checks" in workspace settings, enable the check on a repo, open a PR that adds RSA.
   The video shows this flow end to end for judges who skip it.

## Final module list

### App 1: PQ Ready (Jira, `app/`, the judged installation link)

| Module | Key | Purpose |
|---|---|---|
| `jira:projectPage` | `pq-project-page` | Main UI: repo picker, scan, results, plan, create issues, CBOM |
| `jira:globalPage` | `pq-portfolio` | Portfolio across all scanned repos (reads `pq:scans:index`) |
| `jira:adminPage` | `pq-settings` | Bitbucket repository access token (secret), default repo, scan options |
| `consumer` | `pq-scan-consumer` | Runs scans from queue `pq-scan-queue` (900 s, 1024 MB) |
| `rovo:agent` | `pq-ready-agent` | "PQ Ready" agent, actions below |
| `action` x5 | `pq-scan-summary`, `pq-list-findings`, `pq-explain-finding`, `pq-migration-plan`, `pq-check-snippet` | GET actions wrapping `app/src/rovo` TOOLS |
| `action` (stretch) | `pq-start-scan` | TRIGGER: rescan a repo from chat |
| `rovo:mcp` | `pq-ready-mcp` | Same 5 GET actions as MCP tools |
| `function` | see manifest | Function keys max 23 chars |

### App 2: PQ Ready Guard (Bitbucket, `bitbucket-app/`, stretch)

> Status: planned, not built. The repo has one manifest (app/manifest.yml) and no `bitbucket:mergeCheck`
> module. The PR check inside the Jira app (`checkPullRequest`) runs on demand only.

| Module | Key | Purpose |
|---|---|---|
| `bitbucket:mergeCheck` | `pq-no-new-quantum-crypto` | Fails a PR that adds new high/critical quantum-vulnerable crypto in production code |
| `bitbucket:repoPullRequestCard` | `pq-pr-card` | Shows added / removed findings for the PR |
| `bitbucket:repoCodeOverviewCard` | `pq-repo-card` | Readiness score of the repo's main branch (optional) |

Scanner code is shared by copying `app/src/scanner/` into `bitbucket-app/src/scanner/` with a
`sync-scanner` script before deploy (each Forge app bundles only its own folder; **UNVERIFIED** whether the
bundler follows `../` imports or symlinks, so do not rely on it).

## Data flow

```
                Jira project page (UI Kit)                 Rovo chat / Rovo Studio / MCP client
                     | invoke('startScan')                         | action payload
                     v                                             v
 resolver --> Queue('pq-scan-queue').push({body:{repoId,ref}})   action handlers (app/src/forge/actions.js)
                     |                                             | ctx.store = kvsStore()
                     v                                             v
 pq-scan-consumer: fetch Bitbucket (tar.gz, fallback src walk)   TOOLS.scanSummary / listFindings / ...
   -> scanFiles(files, {repo, commit})                             (app/src/rovo, unchanged)
   -> kvs: pq:scan:{repoId}:latest (chunked if big)
   -> buildMigrationPlan -> kvs: pq:plan:{repoId}:latest
   -> append repoId to pq:scans:index
   -> pq:job:{repoId} = done
                     |
 project page polls getScanStatus, then getScan / getPlan
                     | invoke('createJiraIssues', {repoId, projectKey})
                     v
 resolver (asUser): createmeta -> POST /rest/api/3/issue/bulk (epics) -> bulk (children with parent)
   -> kvs: pq:jira:{repoId}:{projectKey} = { planItemKey: issueKey }

 Bitbucket app (separate install): PR push -> mergeCheck -> diffstat -> src at base+head for changed files
   -> scanFiles x2 -> diffFindings -> {success, message} ; kvs pq:pr:{repoUuid}:{prId}:{commit} -> PR card
```

### Reading Bitbucket from the Jira app

1. Resolve: `GET https://api.bitbucket.org/2.0/repositories/{ws}/{slug}` (main branch, privacy, size), then
   `GET .../refs/branches/{branch}` for the commit hash. Scan by commit hash so results are reproducible.
2. Preferred: one request to `https://bitbucket.org/{ws}/{slug}/get/{hash}.tar.gz`, `node:zlib` gunzip, a
   small ustar reader (handle `L` long names and pax `path`), skip binaries and files over 512 KB, cap the
   archive at 25 MB compressed. **UNVERIFIED** for private repos with a token.
3. Fallback: `src/{hash}/?max_depth=10&pagelen=100` following `next` (reduce depth on HTTP 555), then raw file
   GETs with concurrency 8. Egress budget is ~1,500 requests in a 900 s consumer, so cap at 1,200 files per
   job and record the rest in `skipped` (never silently drop).
4. Auth order: installation secret (admin pasted) > `BB_DEMO_TOKEN` (Forge encrypted environment variable
   that Dorien sets with `forge variables set --encrypt`, read-only repository access token for the public
   demo repo only, used only when repoId equals the demo repo) > anonymous. Reason: anonymous Bitbucket calls
   are limited to 60/hour per IP and Forge egress IPs are shared, so a judge's scan must not depend on them.
   The token never appears in code, logs, KVS or responses.
5. Errors shown to the user in plain words: 401/403 (token missing or lacks `read:repository`), 404 (repo
   name), 429 (rate limited, retry time), 555 (tree too deep, fell back).

### Jira issue creation

- Runs in the resolver with `api.asUser().requestJira` so issues are attributed to the clicking user and
  respect their permissions. Two bulk calls (`POST /rest/api/3/issue/bulk`, max 50 per call) fit in the 25 s
  resolver limit; if a plan has more than 50 items, push the rest to the queue (`pq-scan-queue` with
  `{type:'jira-sync'}`) and use `asApp` there.
- Issue types from `GET /rest/api/3/issue/createmeta/{projectKey}/issuetypes`: Epic per wave if available,
  else Task with label `pq-wave-N`. Children: Task (or Story) with `parent: {key: epicKey}`. **UNVERIFIED**
  on every demo-site project template; fall back to labels only if `parent` is rejected.
- Fields: summary = PlanItem.title, description = PlanItem.description converted to ADF, priority if the
  scheme has it, labels = PlanItem.labels + `pq-ready`. Idempotent through `pq:jira:{repoId}:{projectKey}`.

## Storage keys (KVS)

Aligned with `DEFAULT_KEYS` in `app/src/rovo/store.js` (unchanged):

| Key | Value | Writer |
|---|---|---|
| `pq:scans:index` | `string[]` of repoIds, writers APPEND (move to end on rescan) | scan consumer |
| `pq:scan:{repoId}:latest` | full `scanFiles()` result, or a chunk header (below) | scan consumer |
| `pq:plan:{repoId}:latest` | `buildMigrationPlan()` result | scan consumer |
| `pq:scan:{repoId}:latest:part:{n}` | `findings` slice n (new) | scan consumer |
| `pq:job:{repoId}` | `{state:'queued'|'running'|'done'|'error', jobId, ref, commit, startedAt, finishedAt, files, skipped, error}` (new) | resolver + consumer |
| `pq:jira:{repoId}:{projectKey}` | `{ epics: {1:key,2:key,3:key}, items: {planItemKey: issueKey}, syncedAt }` (new) | resolver |
| `pq:settings` | `{ defaultRepo, includeTests, maxFiles }` (new) | admin page |
| secret `pq:secret:bitbucket` | `{ kind:'access-token', token }` via `kvs.setSecret` (new; an old `api-token` secret is deleted on read) | admin page only |
| Bitbucket app: `pq:pr:{repoUuid}:{prId}:{commit}` | `{ added, removed, checkedAt }` (UUIDs unwrapped) | merge check |

**repoId format (contract note).** KVS keys may not contain `/`. A repoId is `{workspace}:{repoSlug}`
(for example `acme:payments-api`). The UI shows `workspace/repoSlug`; action and resolver inputs accept
either form and normalize `/` to `:` before touching storage.

**Chunking.** One finding is about 1 KB serialized; KVS values max out at 240 KiB (128 KiB for secrets). If the
JSON of a scan exceeds 200,000 bytes, the consumer stores `{...scan, findings: [], findingsParts: n}` at
`latest` and the findings in `:part:0..n-1` (each under 200,000 bytes), writing parts first and the header
last. The Forge `kvsStore()` adapter passed as `ctx.store` reassembles parts on `get(latest)`, so
`app/src/rovo` keeps working unchanged. The plan is stored whole (it groups findings, so it stays small);
the same rule applies if it ever grows.

## Resolver functions (`@forge/resolver`, function key `resolver`)

| Name | Input | Output |
|---|---|---|
| `getContextInfo` | none | `{ projectKey, isAdmin, hasToken, demoRepo, defaultRepo }` |
| `listRepos` | none | `{ repos: [{repoId, display, scannedAt, score, total}] }` from index + headers |
| `startScan` | `{ repo, ref? }` | `{ repoId, jobId }` after a cheap access check |
| `getScanStatus` | `{ repoId }` | `pq:job:{repoId}` |
| `getScan` | `{ repoId, page?, pageSize?, filters? }` | summary, scoreDetails, pqSignals, findings page (keeps responses well under 5 MB) |
| `getPlan` | `{ repoId }` | plan + existing Jira keys from `pq:jira:*` |
| `previewJiraIssues` | `{ repoId, projectKey }` | issue types found, what will be created vs updated |
| `createJiraIssues` | `{ repoId, projectKey }` | `{ created: [...], skipped: [...], errors: [...] }` |
| `getCbom` | `{ repoId }` | CycloneDX 1.6 JSON (`toCBOM(findings, {pqSignals, timestamp, toolVersion})`) |
| `checkSnippet` | `{ code, language?, filename? }` | wraps `TOOLS.checkSnippet` |
| `saveSettings` | `{ defaultRepo?, includeTests?, maxFiles? }` | admin only |
| `saveBitbucketCredential` | `{ token }` (repository access token) | `{ ok, testedRepo? }`; admin only, never echoes the token |
| `deleteBitbucketCredential` | none | `{ ok }`; admin only |

Admin-only resolvers check `context` for site admin (via `GET /rest/api/3/mypermissions?permissions=ADMINISTER`
as user) before writing.

## manifest.yml skeleton (App 1, Jira)

```yaml
app:
  id: ari:cloud:ecosystem::app/REPLACE-AFTER-forge-register
  runtime:
    name: nodejs22.x          # nodejs24.x / nodejs26.x also valid; 22 matches local tests
  rovo:                        # required for rovo:mcp deployments from Jan 5 2027
    tag: pqready               # max 8 chars
    description: Find quantum-vulnerable crypto in Bitbucket repos and plan the migration in Jira
    keywords:                  # combined max 50 chars
      - post-quantum
      - crypto-inventory
      - migration

modules:
  jira:projectPage:
    - key: pq-project-page
      resource: ui-main
      resolver:
        function: resolver
      render: native
      title: PQ Ready
  jira:globalPage:
    - key: pq-portfolio
      resource: ui-main
      resolver:
        function: resolver
      render: native
      title: PQ Ready portfolio
  jira:adminPage:
    - key: pq-settings
      resource: ui-main
      resolver:
        function: resolver
      render: native
      title: PQ Ready settings

  consumer:
    - key: pq-scan-consumer
      queue: pq-scan-queue
      function: scan-worker

  rovo:agent:
    - key: pq-ready-agent
      name: PQ Ready
      description: Answers where your code uses quantum-vulnerable crypto and what to fix first.
      icon: resource:assets;agent.svg
      prompt: resource:agent-prompt;prompt.md
      conversationStarters:
        - Where are we exposed and what do we fix first?
        - Which findings are exposed to harvest-now-decrypt-later?
        - Explain the top finding in plain language
        - Is this snippet quantum-safe?
      actions:
        - pq-scan-summary
        - pq-list-findings
        - pq-explain-finding
        - pq-migration-plan
        - pq-check-snippet

  action:
    - key: pq-scan-summary
      name: Scan summary
      function: act-scan-summary
      actionVerb: GET
      description: Post-quantum readiness of a scanned repository with score formula, counts and top risks.
      inputs:
        repo:
          title: Repository
          type: string
          required: false
          description: workspace/repo as scanned. Omit for the most recently scanned repo.
    - key: pq-list-findings
      name: List findings
      function: act-list-findings
      actionVerb: GET
      description: List quantum-vulnerable or weak crypto findings, most severe first, with filters.
      inputs:
        repo: { title: Repository, type: string, required: false, description: "workspace/repo" }
        severity: { title: Severity, type: string, required: false, description: "critical, high, medium or low" }
        primitive: { title: Primitive, type: string, required: false, description: "key-exchange, signature, encryption, hash, protocol, key-material or certificate" }
        path: { title: Path contains, type: string, required: false, description: "Case-insensitive path substring" }
        hndl: { title: HNDL only, type: boolean, required: false, description: "true = only harvest-now-decrypt-later exposure" }
        context: { title: Code context, type: string, required: false, description: "production, test, vendor or docs" }
        limit: { title: Limit, type: integer, required: false, description: "Max results, default 20, max 100" }
    - key: pq-explain-finding
      name: Explain finding
      function: act-explain-finding
      actionVerb: GET
      description: Explain one finding, the quantum threat, HNDL exposure and the NIST replacement.
      inputs:
        repo: { title: Repository, type: string, required: false, description: "workspace/repo" }
        findingId: { title: Finding id, type: string, required: true, description: "Id from List findings" }
    - key: pq-migration-plan
      name: Migration plan
      function: act-migration-plan
      actionVerb: GET
      description: Prioritized 3-wave post-quantum migration plan for a scanned repository.
      inputs:
        repo: { title: Repository, type: string, required: false, description: "workspace/repo" }
        wave: { title: Wave, type: integer, required: false, description: "1, 2 or 3; omit for all" }
    - key: pq-check-snippet
      name: Check snippet
      function: act-check-snippet
      actionVerb: GET
      description: Scan a pasted code or config snippet for quantum-vulnerable crypto. Nothing is stored.
      inputs:
        code: { title: Code, type: string, required: true, description: "The snippet, max 100 KB" }
        language: { title: Language, type: string, required: false, description: "e.g. python, java, go, nginx, pem" }
        filename: { title: File name, type: string, required: false, description: "e.g. nginx.conf; overrides language" }

  rovo:mcp:
    - key: pq-ready-mcp
      name: PQ Ready
      tools:
        - pq-scan-summary
        - pq-list-findings
        - pq-explain-finding
        - pq-migration-plan
        - pq-check-snippet

  function:
    - key: resolver
      handler: forge/resolver.handler
    - key: scan-worker
      handler: forge/consumer.handler
      timeoutSeconds: 900
      runtime:
        memoryMB: 1024
    - key: act-scan-summary
      handler: forge/actions.scanSummary
    - key: act-list-findings
      handler: forge/actions.listFindings
    - key: act-explain-finding
      handler: forge/actions.explainFinding
    - key: act-migration-plan
      handler: forge/actions.migrationPlan
    - key: act-check-snippet
      handler: forge/actions.checkSnippet

resources:
  - key: ui-main
    path: src/frontend/index.jsx
  - key: assets
    path: resources/assets
  - key: agent-prompt
    path: resources/agent

permissions:
  scopes:
    - read:jira-work
    - write:jira-work
    - storage:app
    - read:chat:rovo
  external:
    fetch:
      backend:
        - api.bitbucket.org
        - bitbucket.org
```

Notes on the skeleton:
- Inline YAML maps for `inputs` are only for readability here; write them as block YAML if `forge lint`
  complains.
- `action` inputs only allow `string | integer | number | boolean`; enum values live in descriptions and are
  validated in code. `TOOL_SCHEMAS.listFindings` declares `severity` and `primitive` as arrays; the action
  adapter splits a comma string ("high,critical") into an array before calling `TOOLS.listFindings` (a single
  string already works). `migrationPlan` also accepts `limit`; add it to the manifest inputs if wanted.
- The action adapter also normalizes `repo` (`acme/payments` to `acme:payments`) because `loadScan` uses the
  input verbatim in the KVS key.
- Handlers live under `app/src/forge/` (new folder): `resolver.js`, `consumer.js`, `actions.js`,
  `kvs-store.js` (the `ctx.store` adapter with chunk reassembly), `bitbucket.js` (fetch + tar reader),
  `jira.js` (createmeta, bulk create, ADF). Frontend under `app/src/frontend/`.
- One resource serves all three pages; the component switches on `context.moduleKey`.

## manifest.yml skeleton (App 2, Bitbucket, stretch)

```yaml
app:
  id: ari:cloud:ecosystem::app/REPLACE-SECOND-APP
  runtime:
    name: nodejs22.x
modules:
  bitbucket:mergeCheck:
    - key: pq-no-new-quantum-crypto
      function: merge-check
      name: No new quantum-vulnerable crypto
      description: Blocks pull requests that add new RSA, ECDSA, ECDH, DH or DSA usage in production code.
      triggers:
        - on-code-pushed
        - on-merge
  bitbucket:repoPullRequestCard:
    - key: pq-pr-card
      resource: ui-bb
      resolver:
        function: bb-resolver
      render: native
      title: PQ Ready
  bitbucket:repoCodeOverviewCard:
    - key: pq-repo-card
      resource: ui-bb
      resolver:
        function: bb-resolver
      render: native
      title: PQ readiness
  function:
    - key: merge-check
      handler: forge/mergeCheck.run
    - key: bb-resolver
      handler: forge/bbResolver.handler
resources:
  - key: ui-bb
    path: src/frontend/bb.jsx
permissions:
  scopes:
    - read:repository:bitbucket
    - read:pullrequest:bitbucket
    - storage:app
```

Merge check logic: `GET /2.0/repositories/{wsUuid}/{repoUuid}/pullrequests/{id}` (source and destination
commit hashes), `GET .../pullrequests/{id}/diffstat` (changed paths, paginated), keep scannable files, cap at
40 files, fetch each at both commits through `requestBitbucket` (`route` with workspace and repo UUIDs),
`scanFiles` both sides, `diffFindings(base, head).added`, fail only on added findings with severity high or
critical in `production` context. Message lists up to 3 as `path:line algorithm -> replacement` and the
count of the rest (message length limit **UNVERIFIED**, keep it under 1,000 chars). Never throw on our own
errors: return `success: true` with a "could not check: reason" message only when the admin marked the check
Not required; otherwise return `success: false` with the reason (a thrown exception is also a failure).

## UI decision

UI Kit (`@forge/react` >= 11.2, `render: native`). Charts: `DonutChart` for severity, `HorizontalBarChart`
for algorithms, `StackBarChart` for primitives by wave. `DynamicTable` for findings, `Lozenge` for severity,
`ProgressBar` for scan progress, `SectionMessage` for errors and the score formula, `Tabs` for
Overview / Findings / Plan / CBOM. No `Icon` component (house rule); our SVG marks via `Image` with local
imports. All copy without em dashes.

## Marketplace bonus

Separate app ID ("PQ Ready" listing copy), free, no licensing. Submit by about Dec 14 (review "within one
week"). Listing needs partner profile, logo, screenshots, highlights, privacy policy, Privacy and Security
answers (egress: bitbucket.org and api.bitbucket.org only, repo contents are processed in Forge and only
findings with redacted snippets are stored), standard EULA, docs URL, and a reason for each scope. Keep the
Codegeist installation link on the unlisted app (listed or submitted apps cannot use installation links).

## Uncertainties and the spike that settles each

| # | Question | Spike (first deploy, Dorien runs `forge deploy`) |
|---|---|---|
| U1 | Does a Jira Forge app's `fetch` reach `api.bitbucket.org` / `bitbucket.org` with a Bearer token? | Resolver that GETs the demo repo metadata with and without token |
| U2 | Does `bitbucket.org/{ws}/{slug}/get/{hash}.tar.gz` accept an access token for private repos, and does an anonymous call count against the 60/h budget? | Same spike, read `X-RateLimit-*` headers if present |
| U3 | ESM (`"type": "module"`) handlers bundle cleanly | Settled locally Dec 10: `npm run check:forge` bundles all 7 handlers and the UI Kit resource with the Forge CLI 16.1.0 bundler. Deploy confirms the runtime. |
| U4 | Merge check timeout | Log elapsed time in the merge check; keep under 20 s |
| U5 | `parent` field and Epic type on demo-site project templates | `previewJiraIssues` on a company-managed and a team-managed project |
| U6 | Repository access tokens on free Bitbucket plans; workspace access tokens plan | Create one on Dorien's workspace |
| U7 | KVS value max 240 KiB vs 128 KiB | Chunk at 200,000 bytes; secrets are tiny anyway |
| U8 | Can a Codegeist entry list two installation links (Jira app + Bitbucket companion)? | Ask in #codegeist-2026 or read Devpost rules in a browser (our fetcher got 403) |
| U9 | Forge bundler and `../` imports or symlinks for sharing the scanner | Use a copy script; no spike needed |
