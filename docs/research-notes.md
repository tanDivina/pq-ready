# Forge platform research notes (Dec 10 2026)

Source of truth for docs/ARCHITECTURE.md. Every claim below was read from the live docs on Dec 10 2026
(most pages fetched as markdown by adding `.md` to the URL, for example
`https://developer.atlassian.com/platform/forge/manifest-reference/modules/rovo-mcp.md`).
Items marked **UNVERIFIED** are inferences or could not be confirmed from a doc; they need a spike on a
real deploy.

---

## 1. Cross-product: one app that reads Bitbucket AND writes Jira?

### What the docs say

- **Multiple-app compatibility supports Jira and Confluence only.** "Only Confluence and Jira Atlassian apps
  are supported." Exactly one app is `required`, the other `optional`.
  https://developer.atlassian.com/platform/forge/app-compatibility/
- **Bitbucket only appears under Global Apps, which are EAP.** "Confluence, Jira and Bitbucket connections
  will be supported in EAP." Global Apps need a sign-up form, must use the `global:ui` module, are reached
  from the site-level app switcher, and "Required linking are not supported for Global Apps."
  Same page, section "Global Apps (EAP)"; module: https://developer.atlassian.com/platform/forge/manifest-reference/modules/global-ui/
  EAP apps cannot be relied on for judges (EAP is opt-in per developer and not for production).
- **Bitbucket scopes and Jira scopes cannot live in one manifest.** Deploy fails with
  "Manifest validation failed: Workspace scopes can not be used with site scopes". Atlassian's own
  workaround: separate manifests with separate app IDs. https://jira.atlassian.com/browse/ECO-329 (closed
  as a docs fix, Jul 2024)
- **`requestJira` from a Bitbucket context is refused** ("Request jira is not allowed from bitbucket
  context"). https://community.developer.atlassian.com/t/error-when-calling-requestjira-from-bitbucket-app/78832
- **`requestBitbucket` only works inside a Bitbucket installation** (it needs a `workspaceId` from the
  Bitbucket extension context; the Authorization header is context-bound).
  https://developer.atlassian.com/platform/forge/apis-reference/fetch-api-product.requestbitbucket/
- **Rovo agents and `rovo:mcp` tools only see the installation's own data.** "app-based Agents only have
  access to the data in the workspace that the app is installed in."
  https://developer.atlassian.com/platform/forge/manifest-reference/modules/rovo-agent/
  The Rovo agent page only documents Jira and Confluence surfaces; Bitbucket is not a Rovo agent surface.
- **External OAuth providers** (`providers.auth` in the manifest) exist for third-party OAuth 2.0 APIs
  (example is Google). They need an OAuth client registered by the developer plus `forge providers configure`.
  https://developer.atlassian.com/platform/forge/manifest-reference/providers/
  https://developer.atlassian.com/platform/forge/use-an-external-oauth-2.0-api-with-fetch/
  Using Bitbucket's own OAuth consumer as an "external" provider from a Jira app is **UNVERIFIED** and adds a
  consent step plus a client secret that Dorien would have to manage. Not chosen.
- **Teamwork Graph** has its own scopes (https://developer.atlassian.com/platform/teamwork-graph/scopes/)
  and indexes metadata about repos/PRs, not file contents. It cannot replace reading source. It is a
  separate $1,500 bonus ("Best Teamwork Graph Integration"); not in scope for the first cut.

### What judges actually have

- Codegeist 2026 judges install entries into **Forge demo sites** ("judges will be using the same demo
  sites which include Rovo"; "The installation link is site agnostic").
  https://community.developer.atlassian.com/t/codegeist-2026-will-judges-test-sites-have-rovo-enabled-and-is-the-forge-llm-module-available-on-them/103823
- A demo site ships "enterprise editions of Jira, Confluence, Jira Service Management, and Rovo".
  **Bitbucket is not listed.** https://developer.atlassian.com/platform/forge/provision-a-demo-development-site/
- Free developer sites often have no Rovo chat; use a demo site for development and the video
  (`forge site provision`, `forge install --demo-site`).
  https://community.developer.atlassian.com/t/rovo-chat-agents-not-available-on-free-developer-site-for-codegeist-2026/103526

### Conclusion

No clean, GA path exists for one Forge app to read Bitbucket with `requestBitbucket` AND create Jira
issues. Judges have Jira + Rovo, probably no Bitbucket workspace. Therefore the judged app must be a
**Jira app** that reaches Bitbucket over plain HTTPS (`fetch` to `api.bitbucket.org` / `bitbucket.org`)
with an optional user-supplied token in KVS secret storage, and must work with zero setup on a public demo
repo. The merge check can only exist in a **separate Bitbucket Forge app** (second app ID).

---

## 2. Module keys, manifest shape, scopes

### Jira

| Module | Key in manifest | Notes |
|---|---|---|
| Project page | `jira:projectPage` | Tab in project nav. URL `/jira/{projectType}/projects/{projectKey}/apps/{appId}/{envId}`. Props: `key`, `resource`, `resolver.function`, `render: native`, `title`, optional `pages`/`sections` subpages. Context has `extension.project.key`. https://developer.atlassian.com/platform/forge/manifest-reference/modules/jira-project-page/ |
| Global page | `jira:globalPage` | Same prop shape, lives under Apps in the top nav. https://developer.atlassian.com/platform/forge/manifest-reference/modules/jira-global-page/ |
| Admin page | `jira:adminPage` | Settings page under Manage apps. https://developer.atlassian.com/platform/forge/manifest-reference/modules/jira-admin-page/ |

Jira scopes (https://developer.atlassian.com/platform/forge/manifest-reference/scopes-product-jira/):
`read:jira-work` (projects, createmeta, issue search), `write:jira-work` (create issues, links).
Forge scopes (https://developer.atlassian.com/platform/forge/manifest-reference/scopes-forge/):
`storage:app` (KVS incl. secrets), `read:chat:rovo` ("Enables actions from your Forge app to be used by
agents created by customers", needed for Rovo Studio / MCP use of our actions).

### Bitbucket (separate app)

| Module | Key | Notes |
|---|---|---|
| Merge check | `bitbucket:mergeCheck` | Props `key`, `function` (or `endpoint`), `name`, `description`, `triggers` (min 1). Scope `read:pullrequest:bitbucket`. https://developer.atlassian.com/platform/forge/manifest-reference/modules/bitbucket-merge-check/ |
| PR sidebar card | `bitbucket:repoPullRequestCard` | `key`, `resource`, `render: native`, `resolver`, `title`, `icon`. Context: `repository.uuid` (wrapped in `{}`). https://developer.atlassian.com/platform/forge/manifest-reference/modules/bitbucket-repository-pull-request-card/ |
| Source page card | `bitbucket:repoCodeOverviewCard` | Right sidebar of the repo source page. Same shape. https://developer.atlassian.com/platform/forge/manifest-reference/modules/bitbucket-repository-code-overview-card/ |
| Repo page | `bitbucket:repoMainMenuPage` | Item under Apps in the repo left nav, full page. (There is no `bitbucket:repoPage`; that URL is 404.) https://developer.atlassian.com/platform/forge/manifest-reference/modules/bitbucket-repository-main-menu-page/ |
| Others seen | `bitbucket:repoPullRequestOverviewPanel`, `bitbucket:repoCodeOverviewPanel`, `bitbucket:repoSettingsMenuPage`, `bitbucket:workspaceSettingsMenuPage` | Same doc tree. |

Merge check contract (verbatim types from the doc):

```ts
interface PRCheckEvent {
  workspace: { uuid: string };      // "{cc8e...}" wrapped
  repository: { uuid: string };
  pullrequest: { id: number };
  trigger: { type: string };        // "on-code-pushed" | "on-reviewer-status-changed" | "on-merge"
  mergeProperties?: { commitMessage: string; commitMessageTruncated: boolean; mergeStrategy: string; closeSourceBranch: boolean }; // on-merge only
}
interface MergeCheckResponse { success: boolean; message?: string }
```

- Triggers: `on-code-pushed` (pre-merge, every push to source branch), `on-reviewer-status-changed`
  (pre-merge), `on-merge` (runs when the user clicks merge; a failed Required check aborts the merge).
- A thrown exception counts as a failure; users can rerun failed checks.
- After install, a **workspace admin must enable "Custom merge checks"** in workspace settings, then an admin
  enables the check per repo/project/workspace, picks branch patterns and Required vs Not required.
- Only invoked for repos where the check is enabled.
- The doc does not state a timeout. **UNVERIFIED**: assume the 55 s trigger-class limit; keep the check
  well under it (cap files, no full scan).

Bitbucket scopes for Forge apps (https://developer.atlassian.com/cloud/bitbucket/rest/intro/#forge-app-and-api-token-scopes):
`read:repository:bitbucket` (src, refs, repo), `read:pullrequest:bitbucket` (PR, diffstat, diff, merge
check triggers), `write:pullrequest:bitbucket` (only if we comment on PRs), `read:workspace:bitbucket`.
Only endpoints marked "Forge app scopes" in the REST docs work through `requestBitbucket`; others 403.
https://community.atlassian.com/forums/Forge-for-Bitbucket-Cloud/403-Forbidden-Calling-BitBucket-REST-API-in-Forge-App/td-p/2678694

### Rovo

`rovo:agent` (https://developer.atlassian.com/platform/forge/manifest-reference/modules/rovo-agent/):
`key`, `name` (max 30 chars), `description`, `icon`, `prompt` (string or `resource:<key>;path`, CLI 10.6+),
`conversationStarters[]`, `actions[]` (action module keys), `skills[]` (rovo:skill, Preview),
`followUpPrompt`. Surfaces: Rovo chat side panel, Jira/Confluence editor AI, Automation.

Actions are the **`action`** module, not `rovo:action`
(https://developer.atlassian.com/platform/forge/manifest-reference/modules/rovo-action/):

```yaml
modules:
  action:
    - key: fetch-timesheet-by-date
      name: Fetch timesheet by date
      function: getTimesheetByDate
      actionVerb: GET            # GET | CREATE | UPDATE | DELETE | TRIGGER
      description: |
        Retrieve a user's timesheet based on a date
      inputs:
        timesheetDate:
          title: Timesheet Date
          type: string           # string | integer | number | boolean only (no enums, arrays, objects)
          required: true
          description: "The date that the user wants a timesheet for"
```

- Handler receives `(payload, context)`; `payload` holds the inputs plus `payload.context` with product ids
  (Jira: `cloudId`, `moduleKey`, `jira.issueKey`/project when invoked from an issue).
- Action data limit 5 MB. Action runtime limit 55 s.
- "Agents triggered by automation rules will not invoke actions with actionVerb CREATE, UPDATE, DELETE, and
  TRIGGER." In chat, CREATE shows a confirmation card (community report, Nov 2026).

`rovo:mcp` (Preview, "fully supported") (https://developer.atlassian.com/platform/forge/manifest-reference/modules/rovo-mcp/):

```yaml
modules:
  rovo:mcp:
    - key: timesheet-mcp
      name: "Timesheet MCP"       # max 30 chars
      tools:                      # action module keys
        - fetch-timesheet-by-date
        - update-timesheet
```

- At most one `rovo:mcp` per app; action keys under 64 chars; at most 50 actions.
- Tools are used by Rovo Studio custom agents; third-party MCP clients (Preview) connect at
  `https://mcp.atlassian.com/forge/<appId>` with OAuth 2.1 after a **site/org admin enables external MCP**
  (Atlassian Administration > Apps > Sites > site > Connected apps, then toggles per tool). Off by default.
- **From Jan 5 2027 apps with `rovo:mcp` must define `app.rovo` metadata** or deployments are blocked. Judging
  runs into Feb 2027, so add it now:
  `app.rovo.tag` (max 8 chars), `description` (max 100 chars), `keywords[]` (combined max 50 chars).
  https://developer.atlassian.com/platform/forge/manifest-reference/#rovo

### Egress

`permissions.external.fetch.backend` lists domains our functions may call; `fetch.client` is for the
browser. Atlassian product API redirects are internal and need no entry. Egress makes the app ineligible for
"Runs on Atlassian" (not a Codegeist requirement). Changing egress later forces a major version and
re-consent. https://developer.atlassian.com/platform/forge/runtime-egress-permissions/
https://developer.atlassian.com/platform/forge/manifest-reference/permissions/

---

## 3. UI Kit vs Custom UI

- UI Kit (`@forge/react`, `render: native`) renders native Atlassian components; React hooks supported.
  https://developer.atlassian.com/platform/forge/ui-kit/
- Charts are built in (need `@forge/react` >= 11.2.0): `BarChart`, `HorizontalBarChart`, `StackBarChart`,
  `HorizontalStackBarChart`, `DonutChart`, `PieChart`, `LineChart`, with `colorPalette` for custom colors.
  https://developer.atlassian.com/platform/forge/ui-kit/components/bar-chart/
- Also: `DynamicTable` (sortable, paginated), `Lozenge`, `Badge`, `ProgressBar`, `SectionMessage`, `Tabs`,
  `Modal`, `Form`, `CodeBlock`, `EmptyState`, `Image` (local import or allow-listed URL), `Frame`
  (embeds a Custom UI resource inside UI Kit for anything bespoke).
- Global Apps (if ever used) require UI Kit.
- House rule "no stock icon sets": do not use UI Kit `Icon`/`AtlassianIcon`; use our own SVGs via `Image`
  with a local import.
- **Recommendation: UI Kit.** Faster, consistent with Atlassian design (Design is 20% of judging), charts
  included, no iframe/CSP setup. Use `Frame` only if a custom score gauge is needed.

---

## 4. Limits

Invocation (https://developer.atlassian.com/platform/forge/limits-invocation/):

| What | Limit |
|---|---|
| UI resolver invocation (user-led) | 25 s |
| Web trigger, `action`, `rovo:agentConnector` | 55 s |
| Async event consumer / scheduled trigger | default 55 s, up to **900 s** with `timeoutSeconds` |
| Single outbound request in a long-running function | 180 s |
| Memory | default 512 MB, up to 1,024 MB (`runtime.memoryMB` on the function) |
| Egress requests per invocation (excludes requestJira etc.) | 100 per runtime minute, scales with `timeoutSeconds` (900 s gives ~1,500) |
| Front-end invoke payload | request 500 KB, response 5 MB |
| Rate | 1,200 invocations/user/min; 7,000/min and 300/s per install |

Async events (https://developer.atlassian.com/platform/forge/runtime-reference/async-events-api/ and
https://developer.atlassian.com/platform/forge/limits-async-events/):

- `import { Queue } from '@forge/events'; new Queue({ key }).push({ body, delayInSeconds? })` returns
  `{ jobId }`. v2 requires the `{ body }` wrapper.
- Manifest: `consumer: [{ key, queue, function }]` (v2 uses `function`, v1 used `resolver`).
- Consumer signature `handler(event, context)`; data on `event.body`.
- Max 50 events per push, 200 KB per push, 500 events/min, 100 KB per event when timeout > 55 s,
  delay up to 15 min, 1,000 cyclic pushes per initial invocation.

KVS (https://developer.atlassian.com/platform/forge/limits-kvs-ce/,
https://developer.atlassian.com/platform/forge/storage-reference/kvs-api/,
https://developer.atlassian.com/platform/forge/storage-reference/kvs-api-secret/):

- `import { kvs } from '@forge/kvs'`; scope `storage:app`.
- Key max 500 chars, regex `/^(?!\s+$)[a-zA-Z0-9:._\s-#]+$/`. **No `/` allowed in keys.**
- Value max 240 KiB (limits page). The secret page says 128 KiB for `setSecret`. Design for the smaller
  number when in doubt.
- 4,000 reads and 4,000 writes per minute, counted in 10 KB units; transactions up to 25 ops / 4 MB.
- `kvs.setSecret` / `kvs.getSecret` / `kvs.deleteSecret`: encrypted, not queryable. Supports TTL.
- Measured locally: the demo-repo scan result is 45,604 bytes for 44 findings (~1 KB per finding), plan
  25,538 bytes, CBOM 22,262 bytes. A scan with more than ~200 findings must be chunked.

Bitbucket API (https://support.atlassian.com/bitbucket-cloud/docs/api-request-limits/):

- Anonymous: **60 requests per hour per IP**. Forge egress IPs are shared by many apps, so anonymous calls
  from Forge can hit 429 at any time. Do not depend on anonymous API calls for the demo.
- Authenticated: repository data `/2.0/repositories/*` 1,000/h (scaled up to 10,000/h for big paid
  workspaces); raw file downloads 5,000/h; archive downloads 1,500/h. Counted per user (or token).
- Tokens: repository / project / workspace **access tokens** (Bearer, scoped to one repo/project/workspace)
  and Atlassian **API tokens with Bitbucket scopes** (Basic auth with account email). App passwords were
  fully disabled on Jun 9 2026.
  https://developer.atlassian.com/cloud/bitbucket/rest/intro/
  https://www.atlassian.com/blog/bitbucket/bitbucket-cloud-transitions-to-api-tokens-enhancing-security-with-app-password-deprecation
  **UNVERIFIED**: which plans allow workspace access tokens (repository access tokens should be fine).

Listing files and reading content:

- `GET /2.0/repositories/{ws}/{slug}/src/{commit}/{path}/` (trailing slash) lists a directory, paginated
  (`pagelen`, follow `next`). `max_depth=N` does a breadth-first recursive listing; too large a depth times
  out with HTTP 555. Same URL on a file returns raw content (`format=meta` gives JSON metadata).
  Scope `read:repository:bitbucket`. https://developer.atlassian.com/cloud/bitbucket/rest/api-group-source/
- Whole-repo archive: `https://bitbucket.org/{ws}/{slug}/get/{commitOrBranch}.tar.gz`. Probed Dec 10 on a
  public repo: HTTP 200, `application/x-tar-gz`, served directly by bitbucket.org (no redirect). One request
  instead of one per file. Decompress with `node:zlib`, parse tar in a ~60 line reader.
  **UNVERIFIED**: whether `/get/` accepts a Bearer access token for private repos and whether it counts
  against the 60/h anonymous API budget. Fallback is the src walk.

---

## 5. Runtime and packages

- `app.runtime.name` accepts `nodejs26.x` (now "recommended"), `nodejs24.x`, `nodejs22.x`. Node 20 is EOL
  (Apr 30 2026). Optional `architecture: arm64`. https://developer.atlassian.com/platform/forge/manifest-reference/#runtimev2
  We stay on `nodejs22.x` per SPEC (matches local Node 22 and the 101 passing tests); moving to 24/26 is a
  one-line change with no major version bump.
- "You can import any built-in, local, or third-party Node modules" (so `node:zlib` is fine). Do not keep
  customer data in global state between invocations.
  https://developer.atlassian.com/platform/forge/function-reference/nodejs-runtime/
- ESM: our `package.json` is `"type": "module"` and handlers use `export`. Forge templates use ESM `export`
  handlers and the CLI bundles the code. **UNVERIFIED** until the first `forge lint`/`forge deploy`.
- Function module: `key` max **23 chars**, `handler: file.export`, `timeoutSeconds` (1-900, consumers and
  scheduled triggers only), `runtime.memoryMB`. https://developer.atlassian.com/platform/forge/manifest-reference/modules/function/
- Packages:
  - `@forge/api`: `fetch` (external), `api.asUser()/asApp().requestJira(route...)`, `requestBitbucket`, `route`.
  - `@forge/resolver`: `new Resolver(); resolver.define(name, fn); export const handler = resolver.getDefinitions()`.
  - `@forge/react` (>= 11.2 for charts) for UI Kit frontends; `@forge/bridge` (`invoke`, `view.getContext`, `router`).
  - `@forge/kvs` (`kvs.get/set/delete`, `setSecret/getSecret/deleteSecret`, `transact`, `query`).
  - `@forge/events` v2 (`Queue`, consumer `function`).
  - `@forge/bitbucket` (`unwrapUuid`/`wrapUuid`) for the Bitbucket app (KVS keys cannot contain `{}`).

---

## 6. Distribution, installation link, Marketplace

Installation link (https://developer.atlassian.com/platform/forge/distribute-your-apps/):

1. `forge deploy -e production`.
2. Developer console > app > Distribution > Edit > **Sharing** (not "Sharing within organization": judges are
   outside Dorien's org) > fill app details > Save.
3. Select which Atlassian apps it installs into (**Jira only** for the main app; picking two means sites need
   both).
4. Copy the installation link. The installer must be a site admin; the screen shows the requested permissions
   (scopes and egress) and lets them pick a site and product.
- Apps "Not sharing" can only be installed by contributors.
- Scope or egress changes after sharing need admin re-consent (major version).
- **Apps with licensing enabled or submitted to Marketplace cannot be shared via installation link.** For the
  Marketplace bonus, list a copy under a **separate app ID** and keep the Codegeist link on the unlicensed app.

Codegeist 2026 facts (community/announcement; Devpost rules page returned 403 to our fetcher):
- Deadline Dec 22 2026 12:00 PT. Bonus awards $1,500 each: Best Rovo Agent, Best MCP App, Best Teamwork
  Graph Integration, Best Marketplace Published App.
  https://community.developer.atlassian.com/t/heads-up-developers-codegeist-2026-is-officially-open/103506
- Installation link required; judges install on their own demo sites.

Marketplace listing (https://developer.atlassian.com/platform/marketplace/listing-forge-apps/):
- Sharing enabled first, then publish via the developer space; Atlassian "aim to provide a decision within
  one week". Submit by about Dec 14 to have a chance before Dec 22.
- Needs: Marketplace partner (developer space) profile, listing copy, logo, screenshots, highlights,
  privacy policy, Privacy and Security tab answers (we send repo content to no third party; we call
  bitbucket.org / api.bitbucket.org only), end-user terms (Atlassian's standard customizable EULA is
  allowed), documentation/support URL, a justification for every scope and every egress host.
  Approval guidelines: https://developer.atlassian.com/platform/marketplace/app-approval-guidelines
- Free apps need no licensing. Paid needs `app.licensing.enabled: true`.
- A Bitbucket-only Forge app could not be listed without picking Jira or Confluence compatibility
  (https://jira.atlassian.com/browse/MP-255). List the Jira app.
