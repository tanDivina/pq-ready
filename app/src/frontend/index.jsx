// PQ Ready UI (UI Kit, render: native). One resource serves three modules, switched on moduleKey:
//   pq-project-page  scan a repo, dashboard, findings, migration plan into this project, PR guard, CBOM
//   pq-portfolio     all scanned repos, open one read-only (no Jira project, so no issue creation)
//   pq-settings      Bitbucket token (admin only), default repo, file limit
// House rules: no Icon component, no emoji, no em dashes in copy. Every number comes from a stored scan.

import React, { useEffect, useRef, useState } from 'react';
import ForgeReconciler, {
  Box, Button, ButtonGroup, CodeBlock, DonutChart, DynamicTable, EmptyState, Heading, HorizontalBarChart, BarChart,
  Inline, Label, Link, Lozenge, Modal, ModalBody, ModalFooter, ModalHeader, ModalTitle, ModalTransition, ProgressBar,
  SectionMessage, Select, Spinner, Stack, Tab, TabList, TabPanel, Tabs, Text, TextArea, Textfield, Toggle,
  useProductContext, xcss,
} from '@forge/react';
import { invoke } from '@forge/bridge';

// ------------------------------------------------------------------------------------------------
// Helpers

async function call(name, payload) {
  const r = await invoke(name, payload || {});
  if (!r || !r.ok) throw new Error((r && r.error) || 'No response from PQ Ready.');
  return r.data;
}

const SEV_APPEARANCE = { critical: 'removed', high: 'moved', medium: 'new', low: 'default' };
const PRIMITIVE_LABEL = { 'key-exchange': 'Key exchange', signature: 'Signature', encryption: 'Encryption', hash: 'Hash', protocol: 'Protocol', 'key-material': 'Key material', certificate: 'Certificate' };
const THREAT_LABEL = { 'shor-broken': "broken by Shor's algorithm", 'grover-weakened': "weakened by Grover's algorithm", 'classically-weak': 'weak today' };
const EFFORT_LABEL = { S: 'Small', M: 'Medium', L: 'Large' };
function verdict(score) {
  if (score >= 90) return { appearance: 'success', text: 'Ready' };
  if (score >= 70) return { appearance: 'inprogress', text: 'Mostly ready' };
  if (score >= 40) return { appearance: 'moved', text: 'Migration needed' };
  return { appearance: 'removed', text: 'High exposure' };
}
const plural = (n, one, many) => `${n} ${n === 1 ? one : (many || `${one}s`)}`;
const PRIO_APPEARANCE = { Highest: 'removed', High: 'moved', Medium: 'default', Low: 'default' };
const SEV_COLORS = [
  { key: 'Critical', value: '#AE2E24' }, { key: 'High', value: '#E56910' },
  { key: 'Medium', value: '#B38600' }, { key: 'Low', value: '#8590A2' },
];
const SEVERITY_OPTIONS = ['critical', 'high', 'medium', 'low'].map((v) => ({ label: cap(v), value: v }));
const PRIMITIVE_OPTIONS = [
  ['key-exchange', 'Key exchange'], ['signature', 'Signature'], ['encryption', 'Encryption'], ['hash', 'Hash'],
  ['protocol', 'Protocol'], ['key-material', 'Key material'], ['certificate', 'Certificate'],
].map(([value, label]) => ({ value, label }));
const CONTEXT_OPTIONS = ['production', 'test', 'vendor', 'docs'].map((v) => ({ label: cap(v), value: v }));

function cap(s) { return s ? s[0].toUpperCase() + s.slice(1) : s; }
function when(iso) {
  if (!iso) return 'unknown time';
  const d = new Date(iso);
  return `${d.toISOString().slice(0, 10)} ${d.toISOString().slice(11, 16)} UTC`;
}
const values = (opts) => (opts || []).map((o) => o.value);

const card = xcss({ padding: 'space.200', borderRadius: 'border.radius', borderColor: 'color.border', borderWidth: 'border.width', borderStyle: 'solid', backgroundColor: 'elevation.surface' });
const scoreBox = xcss({ padding: 'space.200', borderRadius: 'border.radius', backgroundColor: 'color.background.neutral' });
const tile = xcss({ padding: 'space.150', borderRadius: 'border.radius', borderColor: 'color.border', borderWidth: 'border.width', borderStyle: 'solid', minWidth: '150px' });

function ErrorBox({ error, title }) {
  if (!error) return null;
  return <SectionMessage appearance="error" title={title || 'Something went wrong'}><Text>{error}</Text></SectionMessage>;
}

function Stat({ label, value, hint }) {
  return (
    <Box xcss={tile}>
      <Stack space="space.050">
        <Text size="small" color="color.text.subtle">{label}</Text>
        <Heading as="h3" size="large">{String(value)}</Heading>
        {hint ? <Text size="small" color="color.text.subtlest">{hint}</Text> : null}
      </Stack>
    </Box>
  );
}

// ------------------------------------------------------------------------------------------------
// Scan view (dashboard, findings, plan, PR guard, CBOM)

function Overview({ d }) {
  const sev = d.bySeverity.map((s) => ({ label: s.label, count: s.count })).filter((s) => s.count);
  const v = verdict(d.score.value);
  const critical = (d.bySeverity.find((x) => x.key === 'critical') || {}).count || 0;
  return (
    <Stack space="space.300">
      <Inline space="space.300" alignBlock="start" shouldWrap>
        <Box xcss={scoreBox}>
          <Stack space="space.100">
            <Text size="small" color="color.text.subtle">Post-quantum readiness</Text>
            <Inline space="space.150" alignBlock="center">
              <Heading as="h2" size="xxlarge">{`${d.score.value} / 100`}</Heading>
              <Lozenge appearance={v.appearance} isBold>{v.text}</Lozenge>
            </Inline>
            {d.repo.htmlUrl ? <Link href={d.repo.htmlUrl} openNewTab>{d.repo.display}</Link> : <Text>{d.repo.display}</Text>}
            <Text size="small" color="color.text.subtlest">{`Commit ${d.repo.shortCommit || 'unknown'}${d.repo.branch ? ` (${d.repo.branch})` : ''}, ${d.totals.scannedFiles} files, scanned ${when(d.repo.scannedAt)}`}</Text>
          </Stack>
        </Box>
        <Inline space="space.150" shouldWrap>
          <Stat label="Findings" value={d.totals.findings} hint={`${critical} critical`} />
          <Stat label="Harvest now, decrypt later" value={d.totals.hndl} hint="recordable today, decryptable later" />
          <Stat label="Quantum-breakable, in production" value={d.totals.shorBrokenProduction} hint={`${d.totals.shorBroken} in all code`} />
          <Stat label="Post-quantum crypto in production" value={d.totals.pqSignalsProduction} hint={`places, ${plural(d.score.pqAlgorithms.length, 'algorithm family', 'algorithm families')}`} />
        </Inline>
      </Inline>

      {d.totals.findings ? (
        <Text>{d.totals.hndl > 0
          ? `${plural(d.totals.hndl, 'place protects', 'places protect')} data that can be recorded today and decrypted once a large quantum computer exists. Start with Wave 1 of the migration plan.`
          : 'Nothing found here protects data that can be recorded today and decrypted later. The remaining items are signatures and hygiene: see Waves 2 and 3 of the migration plan.'}</Text>
      ) : null}

      {d.truncated.length ? (
        <SectionMessage appearance="warning" title="Some counts are capped">
          <Text>{`${d.truncated.length} rule matches hit the per-file cap, so the real count is higher and the score is optimistic.`}</Text>
        </SectionMessage>
      ) : null}

      <Inline space="space.300" shouldWrap alignBlock="start">
        <Box xcss={card}>
          <Stack space="space.100">
            <Heading as="h3" size="small">Most severe</Heading>
            {d.topRisks.length ? d.topRisks.map((t, i) => <Text key={`r${i}`}>{`${i + 1}. ${t}`}</Text>) : <Text>None.</Text>}
          </Stack>
        </Box>
        <Box xcss={card}>
          <Stack space="space.100">
            <Heading as="h3" size="small">Post-quantum crypto already present</Heading>
            {d.pqSignals.length ? d.pqSignals.slice(0, 12).map((p, i) => (
              <Inline key={`p${i}`} space="space.100" alignBlock="center">
                <Lozenge appearance={p.counted ? 'success' : 'default'}>{p.algorithm}</Lozenge>
                {p.url ? <Link href={p.url} openNewTab>{`${p.path}:${p.line}`}</Link> : <Text>{`${p.path}:${p.line}`}</Text>}
                {!p.counted ? <Text size="small" color="color.text.subtlest">{`${p.context}, not counted`}</Text> : null}
              </Inline>
            )) : <Text>No ML-KEM, ML-DSA, SLH-DSA or hybrid key exchange detected yet.</Text>}
            {d.pqSignals.length > 12 ? <Text size="small">{`and ${d.pqSignals.length - 12} more`}</Text> : null}
          </Stack>
        </Box>
      </Inline>

      {d.totals.findings === 0 ? (
        <SectionMessage appearance="success" title="No quantum-vulnerable crypto found">
          <Text>{`PQ Ready scanned ${d.totals.scannedFiles} files and found no RSA, ECDSA, ECDH, DH, DSA or weak legacy crypto.`}</Text>
        </SectionMessage>
      ) : (
        <Inline space="space.300" shouldWrap alignBlock="start">
          <Box xcss={card}>
            <DonutChart title="Findings by severity" subtitle={`${d.totals.findings} findings`} data={sev} colorAccessor="label" valueAccessor="count" labelAccessor="label" colorPalette={SEV_COLORS} width={300} height={300} />
          </Box>
          <Box xcss={card}>
            <HorizontalBarChart title="Findings by primitive" data={[...d.byPrimitive].reverse()} xAccessor="label" yAccessor="count" width={420} height={300} />
          </Box>
          <Box xcss={card}>
            <HorizontalBarChart title="Findings by algorithm family" data={d.byFamily || []} xAccessor="family" yAccessor="count" width={420} height={300} />
          </Box>
        </Inline>
      )}

      <SectionMessage appearance="information" title="How this score is calculated">
        <Stack space="space.100">
          <CodeBlock language="text" text={d.score.lines.join('\n')} />
          <Text size="small">{d.score.weightsText}</Text>
          <Text size="small">No findings gives 100. One critical finding gives 86. Post-quantum algorithms in production close part of the remaining gap and never hide findings.</Text>
        </Stack>
      </SectionMessage>
      {d.totals.skippedFiles ? <Text size="small" color="color.text.subtlest">{`${d.totals.skippedFiles} files skipped (binary, too large, lockfiles, minified or over the file limit).`}</Text> : null}
    </Stack>
  );
}

function FindingModal({ f, onClose }) {
  return (
    <Modal onClose={onClose} width="large">
      <ModalHeader><ModalTitle>{`${f.algorithm} at ${f.path}:${f.line}`}</ModalTitle></ModalHeader>
      <ModalBody>
        <Stack space="space.200">
          <Inline space="space.100" shouldWrap>
            <Lozenge appearance={SEV_APPEARANCE[f.severity]} isBold>{cap(f.severity)}</Lozenge>
            <Lozenge>{PRIMITIVE_LABEL[f.primitive] || f.primitive}</Lozenge>
            <Lozenge>{THREAT_LABEL[f.threat] || f.threat}</Lozenge>
            {f.hndl ? <Lozenge appearance="removed">harvest now, decrypt later</Lozenge> : null}
            <Lozenge>{`${f.context} code`}</Lozenge>
            <Lozenge>{`confidence ${f.confidence}`}</Lozenge>
            <Lozenge>{`effort: ${(EFFORT_LABEL[f.effort] || f.effort || '').toLowerCase()}`}</Lozenge>
          </Inline>
          <CodeBlock language="text" text={f.snippet || ''} />
          <Text><Text as="strong">Replace with: </Text>{f.replaceWith}</Text>
          {f.hybrid ? <Text><Text as="strong">Transition: </Text>{f.hybrid}</Text> : null}
          <Text>{f.notes}</Text>
          <Stack space="space.050">
            <Text><Text as="strong">References</Text></Text>
            {f.references.map((r) => <Link key={r} href={r} openNewTab>{r}</Link>)}
          </Stack>
          <Text size="small" color="color.text.subtlest">{`Rule ${f.ruleId}, finding id ${f.id}`}</Text>
        </Stack>
      </ModalBody>
      <ModalFooter>
        {f.url ? <Link href={f.url} openNewTab>Open in Bitbucket</Link> : null}
        <Button appearance="primary" onClick={onClose}>Close</Button>
      </ModalFooter>
    </Modal>
  );
}

function Findings({ repoId, facets }) {
  const [sev, setSev] = useState([]);
  const [prim, setPrim] = useState([]);
  const [ctx, setCtx] = useState([]);
  const [hndl, setHndl] = useState(false);
  const [text, setText] = useState('');
  const [page, setPage] = useState(1);
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);
  const [open, setOpen] = useState(null);

  useEffect(() => {
    let live = true;
    setLoading(true);
    call('getScan', { repo: repoId, page, pageSize: 100, filters: { severity: values(sev), primitive: values(prim), context: values(ctx), hndl: hndl || undefined, text } })
      .then((d) => { if (live) { setData(d.findings); setError(null); } })
      .catch((e) => live && setError(e.message))
      .finally(() => live && setLoading(false));
    return () => { live = false; };
  }, [repoId, page, JSON.stringify([sev, prim, ctx, hndl, text])]);

  const resetPage = (fn) => (v) => { setPage(1); fn(v); };
  const head = {
    cells: [
      { key: 'sev', content: 'Severity', isSortable: true }, { key: 'alg', content: 'Algorithm', isSortable: true },
      { key: 'prim', content: 'Primitive', isSortable: true }, { key: 'loc', content: 'Location', isSortable: true },
      { key: 'ctx', content: 'Context', isSortable: true }, { key: 'fix', content: 'Replace with' }, { key: 'more', content: '' },
    ],
  };
  const rank = { critical: 0, high: 1, medium: 2, low: 3 };
  const rows = (data ? data.items : []).map((f) => ({
    key: f.id,
    cells: [
      { key: rank[f.severity], content: <Inline space="space.050"><Lozenge appearance={SEV_APPEARANCE[f.severity]} isBold={f.severity === 'critical'}>{cap(f.severity)}</Lozenge>{f.hndl ? <Lozenge appearance="removed">HNDL</Lozenge> : null}</Inline> },
      { key: f.algorithm, content: f.algorithm },
      { key: f.primitive, content: PRIMITIVE_LABEL[f.primitive] || f.primitive },
      { key: `${f.path}:${String(f.line).padStart(6, '0')}`, content: f.url ? <Link href={f.url} openNewTab>{`${f.path}:${f.line}`}</Link> : `${f.path}:${f.line}` },
      { key: f.context, content: cap(f.context) },
      { key: 'fix', content: f.replaceWith },
      { key: 'more', content: <Button spacing="compact" onClick={() => setOpen(f)}>Details</Button> },
    ],
  }));
  const opts = (all, present) => all.filter((o) => present.includes(o.value));

  return (
    <Stack space="space.200">
      <Inline space="space.150" shouldWrap alignBlock="end">
        <Box xcss={xcss({ minWidth: '180px' })}><Label labelFor="f-sev">Severity</Label><Select inputId="f-sev" isMulti options={opts(SEVERITY_OPTIONS, facets.severities)} value={sev} onChange={resetPage((v) => setSev(v || []))} placeholder="All" /></Box>
        <Box xcss={xcss({ minWidth: '200px' })}><Label labelFor="f-prim">Primitive</Label><Select inputId="f-prim" isMulti options={opts(PRIMITIVE_OPTIONS, facets.primitives)} value={prim} onChange={resetPage((v) => setPrim(v || []))} placeholder="All" /></Box>
        <Box xcss={xcss({ minWidth: '180px' })}><Label labelFor="f-ctx">Code context</Label><Select inputId="f-ctx" isMulti options={opts(CONTEXT_OPTIONS, facets.contexts)} value={ctx} onChange={resetPage((v) => setCtx(v || []))} placeholder="All" /></Box>
        <Box xcss={xcss({ minWidth: '220px' })}><Label labelFor="f-text">Path, algorithm or code</Label><Textfield id="f-text" value={text} onChange={(e) => { setPage(1); setText(e.target.value); }} placeholder="Filter" /></Box>
        <Inline space="space.050" alignBlock="center"><Toggle id="f-hndl" isChecked={hndl} onChange={() => { setPage(1); setHndl(!hndl); }} /><Label labelFor="f-hndl">Harvest now, decrypt later only</Label></Inline>
      </Inline>
      <ErrorBox error={error} />
      {data ? <Text size="small">{`${data.total} finding${data.total === 1 ? '' : 's'} match. Sorted by severity, then exposure. HNDL: harvest now, decrypt later.`}</Text> : null}
      <DynamicTable head={head} rows={rows} rowsPerPage={20} isLoading={loading && !data}
        emptyView={<Text>No findings match these filters.</Text>} />
      {data && data.pages > 1 ? (
        <Inline space="space.100" alignBlock="center">
          <Button isDisabled={page <= 1} onClick={() => setPage(page - 1)}>Previous 100</Button>
          <Text>{`Set ${data.page} of ${data.pages}`}</Text>
          <Button isDisabled={page >= data.pages} onClick={() => setPage(page + 1)}>Next 100</Button>
        </Inline>
      ) : null}
      <ModalTransition>{open ? <FindingModal f={open} onClose={() => setOpen(null)} /> : null}</ModalTransition>
    </Stack>
  );
}

function Plan({ repoId, projectKey }) {
  const [plan, setPlan] = useState(null);
  const [error, setError] = useState(null);
  const [preview, setPreview] = useState(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState(null);
  const [expanded, setExpanded] = useState(null);

  const load = () => call('getPlan', { repo: repoId, projectKey }).then(setPlan).catch((e) => setError(e.message));
  useEffect(() => { load(); }, [repoId]);

  async function doPreview() {
    setBusy(true); setError(null); setResult(null);
    try { setPreview(await call('previewJiraIssues', { repo: repoId, projectKey })); } catch (e) { setError(e.message); }
    setBusy(false);
  }
  async function doCreate() {
    setBusy(true); setError(null);
    try { setResult(await call('createJiraIssues', { repo: repoId, projectKey })); setPreview(null); await load(); } catch (e) { setError(e.message); setPreview(null); }
    setBusy(false);
  }

  if (error && !plan) return <ErrorBox error={error} />;
  if (!plan) return <Spinner label="Loading plan" />;
  if (!plan.found) return <EmptyState header="No plan yet" description="Run a scan to build a migration plan." />;
  const total = plan.waves.reduce((n, w) => n + w.items.length, 0);

  return (
    <Stack space="space.300">
      <Inline space="space.200" alignBlock="center" spread="space-between" shouldWrap>
        <Text>{`${total} plan item${total === 1 ? '' : 's'} in 3 waves. Each item is one actionable change and becomes one Jira issue under its wave epic.`}</Text>
        {projectKey ? (
          <Button appearance="primary" isDisabled={busy || !total} onClick={doPreview}>{plan.syncedAt ? `Update issues in ${projectKey}` : `Create issues in ${projectKey}`}</Button>
        ) : <Text size="small" color="color.text.subtlest">Open PQ Ready from a Jira project to create issues.</Text>}
      </Inline>
      {plan.syncedAt ? <Text size="small" color="color.text.subtlest">{`Last synced to ${projectKey} ${when(plan.syncedAt)}. Running it again updates the issues it created instead of adding new ones.`}</Text> : null}
      <ErrorBox error={error} title="Jira sync failed" />
      {result ? (
        <SectionMessage appearance={result.errors.length ? 'warning' : 'success'} title={result.partial ? `Jira sync partly done in ${result.projectKey}` : `Jira sync finished in ${result.projectKey}`}>
          <Stack space="space.100">
            <Text>{`${result.created.length} created, ${result.updated.length} updated, ${result.unchanged.length} unchanged, ${result.errors.length} failed.`}</Text>
            <Link href={`/issues/?jql=${encodeURIComponent(`project = ${result.projectKey} AND labels = pq-ready ORDER BY created ASC`)}`} openNewTab>{`Open the issues in ${result.projectKey}`}</Link>
            {result.partial ? <Text>{`Stopped early to stay within the Jira time limit; ${result.remaining} still to do. Click the button again to continue. Issues already created are remembered.`}</Text> : null}
            {!result.parentLinked ? <Text>This project does not accept epic links, so issues are grouped by the labels pq-wave-1, pq-wave-2 and pq-wave-3.</Text> : null}
            {result.errors.slice(0, 5).map((e, i) => <Text key={`e${i}`}>{`${e.planKey || `wave ${e.wave} epic`}: ${e.message}`}</Text>)}
          </Stack>
        </SectionMessage>
      ) : null}
      {plan.waves.map((w) => (
        <Box key={`w${w.wave}`} xcss={card}>
          <Stack space="space.150">
            <Inline space="space.150" alignBlock="center" shouldWrap>
              <Heading as="h3" size="medium">{w.title}</Heading>
              {w.epicKey ? <Link href={`/browse/${w.epicKey}`}>{w.epicKey}</Link> : null}
              <Text size="small" color="color.text.subtlest">{`${plural(w.items.length, 'change')}, ${plural(w.items.reduce((n, it) => n + it.findings, 0), 'finding')}`}</Text>
            </Inline>
            <Text>{w.rationale}</Text>
            <DynamicTable
              head={{ cells: [{ key: 'p', content: 'Priority', width: 9 }, { key: 't', content: 'Change', width: 55 }, { key: 'e', content: 'Effort', width: 9 }, { key: 'n', content: 'Findings', width: 8 }, { key: 'j', content: 'Jira', width: 10 }, { key: 'd', content: '', width: 9 }] }}
              rows={w.items.map((it) => ({
                key: it.key,
                cells: [
                  { key: 'p', content: <Lozenge appearance={PRIO_APPEARANCE[it.priority]}>{it.priority}</Lozenge> },
                  { key: 't', content: it.title },
                  { key: 'e', content: EFFORT_LABEL[it.effort] || it.effort },
                  { key: 'n', content: String(it.findings) },
                  { key: 'j', content: it.issueKey ? <Link href={`/browse/${it.issueKey}`}>{it.issueKey}</Link> : (plan.syncedAt ? <Text color="color.text.subtlest">not created</Text> : '') },
                  { key: 'd', content: <Button spacing="compact" onClick={() => setExpanded(it)}>Details</Button> },
                ],
              }))}
              emptyView={<Text>Nothing in this wave.</Text>}
            />
          </Stack>
        </Box>
      ))}
      <ModalTransition>
        {preview ? (
          <Modal onClose={() => setPreview(null)} width="large">
            <ModalHeader><ModalTitle>{plan.syncedAt ? `Update the plan in ${projectKey}` : `Create the plan in ${projectKey}`}</ModalTitle></ModalHeader>
            <ModalBody>
              <Stack space="space.150">
                {!preview.canCreate ? <SectionMessage appearance="error"><Text>This project has no standard issue type PQ Ready can create.</Text></SectionMessage> : null}
                <Text>{`${preview.toCreate} to create, ${preview.toUpdate} to update: one ${preview.epicType ? preview.epicType.name : (preview.childType && preview.childType.name)} per wave and one ${preview.childType ? preview.childType.name : 'issue'} per plan item${preview.supportsParent ? ', linked to its wave' : ', grouped by wave labels'}.`}</Text>
                <Text size="small">Issues are created as you, with labels pq-ready and the repository, so a later run finds and updates them.</Text>
                <DynamicTable
                  head={{ cells: [{ key: 'a', content: 'Action' }, { key: 'k', content: 'Type' }, { key: 't', content: 'Summary' }, ...(preview.toUpdate ? [{ key: 'i', content: 'Issue' }] : [])] }}
                  rows={preview.rows.map((r, i) => ({ key: `r${i}`, cells: [
                    { key: 'a', content: <Lozenge appearance={r.action === 'create' ? 'new' : 'inprogress'}>{cap(r.action)}</Lozenge> },
                    { key: 'k', content: r.kind || '' }, { key: 't', content: r.title }, ...(preview.toUpdate ? [{ key: 'i', content: r.issueKey || '' }] : []),
                  ] }))}
                  rowsPerPage={10}
                />
              </Stack>
            </ModalBody>
            <ModalFooter>
              <Button appearance="subtle" onClick={() => setPreview(null)}>Cancel</Button>
              <Button appearance="primary" isDisabled={busy || !preview.canCreate} onClick={doCreate}>{busy ? 'Working' : !preview.toUpdate ? `Create ${plural(preview.toCreate, 'issue')}` : !preview.toCreate ? `Update ${plural(preview.toUpdate, 'issue')}` : `Create ${preview.toCreate} and update ${preview.toUpdate}`}</Button>
            </ModalFooter>
          </Modal>
        ) : null}
        {expanded ? (
          <Modal onClose={() => setExpanded(null)} width="large">
            <ModalHeader><ModalTitle>{expanded.title}</ModalTitle></ModalHeader>
            <ModalBody><CodeBlock language="markdown" text={expanded.description} shouldWrapLongLines /></ModalBody>
            <ModalFooter><Button appearance="primary" onClick={() => setExpanded(null)}>Close</Button></ModalFooter>
          </Modal>
        ) : null}
      </ModalTransition>
    </Stack>
  );
}

function PrGuard({ repoId, display, demoRepo }) {
  const [pr, setPr] = useState('');
  const [res, setRes] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  async function check() {
    setBusy(true); setError(null); setRes(null);
    try { setRes(await call('checkPullRequest', { repo: repoId, prId: pr })); } catch (e) { setError(e.message); }
    setBusy(false);
  }
  const table = (list) => (
    <DynamicTable
      head={{ cells: [{ key: 's', content: 'Severity' }, { key: 'a', content: 'Algorithm' }, { key: 'l', content: 'Location' }, { key: 'r', content: 'Replace with' }] }}
      rows={list.map((f, i) => ({ key: `${f.id}${i}`, cells: [
        { key: 's', content: <Lozenge appearance={SEV_APPEARANCE[f.severity]}>{cap(f.severity)}</Lozenge> },
        { key: 'a', content: f.algorithm }, { key: 'l', content: `${f.path}:${f.line} (${f.context})` }, { key: 'r', content: f.replaceWith || '' },
      ] }))}
    />
  );
  const appearance = res ? { block: 'error', warn: 'warning', pass: 'success' }[res.verdict] : 'information';
  return (
    <Stack space="space.200">
      <Text>{`Checks only the files a pull request in ${display} changes, at both commits, and reports crypto the pull request adds. It blocks new quantum-breakable crypto at high or critical severity in production code.`}</Text>
      <Inline space="space.100" alignBlock="end">
        <Box><Label labelFor="pr-id">Pull request number</Label><Textfield id="pr-id" value={pr} onChange={(e) => setPr(e.target.value)} placeholder="For example 1" /></Box>
        <Button appearance="primary" isDisabled={busy || !pr.trim()} onClick={check}>{busy ? 'Checking' : 'Check pull request'}</Button>
      </Inline>
      {demoRepo && demoRepo.replace('/', ':') === repoId ? <Text size="small" color="color.text.subtlest">Demo repository: try pull request 1.</Text> : null}
      {busy ? <ProgressBar isIndeterminate ariaLabel="Checking pull request" /> : null}
      <ErrorBox error={error} />
      {res ? (
        <Stack space="space.200">
          <SectionMessage appearance={appearance} title={res.verdict === 'block' ? 'Would block the merge' : res.verdict === 'warn' ? 'Passes, with lower-risk additions' : 'Passes'}>
            <Stack space="space.100">
              <Text>{res.verdict === 'block'
                ? `This pull request adds ${plural(res.blocking.length, 'quantum-vulnerable crypto use')} in production code.`
                : res.verdict === 'warn'
                  ? `This pull request adds ${plural(res.warnings.length, 'lower-risk crypto use')} to review. Nothing blocks the merge.`
                  : 'This pull request adds no quantum-vulnerable crypto.'}</Text>
              <Text>{res.headScore < res.baseScore ? `Readiness of the changed files drops from ${res.baseScore} to ${res.headScore}.` : res.headScore > res.baseScore ? `Readiness of the changed files rises from ${res.baseScore} to ${res.headScore}.` : `Readiness of the changed files stays at ${res.headScore}.`}</Text>
              <Link href={res.pr.htmlUrl} openNewTab>{`#${res.pr.id} ${res.pr.title}`}</Link>
              <Text size="small">{`${res.filesScanned} of ${plural(res.changedFiles, 'changed file')} scanned.`}</Text>
              {res.notChecked.length ? <Text size="small">{`${res.notChecked.length} changed file${res.notChecked.length === 1 ? ' was' : 's were'} not checked (over the 40 file limit, or not readable at the source commit): ${res.notChecked.slice(0, 5).join(', ')}${res.notChecked.length > 5 ? ', ...' : ''}.`}</Text> : null}
            </Stack>
          </SectionMessage>
          {res.blocking.length ? <Stack space="space.100"><Heading as="h4" size="small">Blocking</Heading>{table(res.blocking)}</Stack> : null}
          {res.warnings.length ? <Stack space="space.100"><Heading as="h4" size="small">To review</Heading>{table(res.warnings)}</Stack> : null}
          {res.removed.length ? <Text>{`${res.removed.length} finding${res.removed.length === 1 ? '' : 's'} removed by this pull request.`}</Text> : null}
          {res.pqAdded.length ? <Text>{`Adds post-quantum crypto: ${res.pqAdded.map((p) => p.algorithm).join(', ')}.`}</Text> : null}
        </Stack>
      ) : null}
      <Text size="small" color="color.text.subtlest">This check runs on demand. Planned: a Bitbucket merge check that runs the same check on every pull request.</Text>
    </Stack>
  );
}

function Cbom({ repoId }) {
  const [c, setC] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const LIMIT = 400000;
  async function gen() {
    setBusy(true); setError(null);
    try { setC(await call('getCbom', { repo: repoId })); } catch (e) { setError(e.message); }
    setBusy(false);
  }
  useEffect(() => { gen(); }, [repoId]);
  return (
    <Stack space="space.200">
      <Text>A CycloneDX 1.6 cryptography bill of materials: one cryptographic asset per algorithm with every occurrence as evidence, including post-quantum assets already in use. Hand it to security or compliance as the cryptography inventory of this repository.</Text>
      <Box><Button onClick={gen} isDisabled={busy}>{busy ? 'Generating' : 'Regenerate CBOM'}</Button></Box>
      <ErrorBox error={error} />
      {c ? (
        <Stack space="space.100">
          <Text><Text as="strong">{c.fileName}</Text>{` ${c.components} components, ${Math.round(c.bytes / 1024)} KB. Use the copy button on the code block to save it.`}</Text>
          {c.bytes > LIMIT ? <SectionMessage appearance="warning"><Text>{`The CBOM is ${Math.round(c.bytes / 1024)} KB; only the first ${LIMIT / 1000} KB are shown here.`}</Text></SectionMessage> : null}
          <CodeBlock language="json" text={c.bytes > LIMIT ? c.json.slice(0, LIMIT) : c.json} showLineNumbers />
        </Stack>
      ) : null}
    </Stack>
  );
}

function Snippet() {
  const [code, setCode] = useState('');
  const [name, setName] = useState('');
  const [res, setRes] = useState(null);
  const [error, setError] = useState(null);
  async function check() {
    setError(null);
    try { setRes(await call('checkSnippet', { code, filename: name.trim() || undefined })); } catch (e) { setError(e.message); }
  }
  return (
    <Stack space="space.150">
      <Text>Paste code or config to check it before you commit. Nothing is stored.</Text>
      <Box><Label labelFor="sn-name">File name (optional, picks the parser)</Label><Textfield id="sn-name" value={name} onChange={(e) => setName(e.target.value)} placeholder="nginx.conf, keys.ts, sshd_config" /></Box>
      <Box><Label labelFor="sn-code">Snippet</Label><TextArea id="sn-code" value={code} onChange={(e) => setCode(e.target.value)} resize="vertical" /></Box>
      <Box><Button appearance="primary" onClick={check} isDisabled={!code.trim()}>Check snippet</Button></Box>
      <ErrorBox error={error} />
      {res ? (
        <Stack space="space.150">
          <SectionMessage appearance={res.findings.length ? 'warning' : 'success'} title={res.findings.length ? `${plural(res.findings.length, 'finding')} in this snippet` : 'No quantum-vulnerable crypto in this snippet'}>
            <Text>Scanned in memory, nothing stored.</Text>
          </SectionMessage>
          {res.findings.length ? (
            <DynamicTable
              head={{ cells: [{ key: 'l', content: 'Line', width: 6 }, { key: 's', content: 'Severity', width: 14 }, { key: 'a', content: 'Algorithm', width: 30 }, { key: 'r', content: 'Replace with', width: 50 }] }}
              rows={res.findings.map((f, i) => ({ key: `s${i}`, cells: [
                { key: 'l', content: String(f.line) },
                { key: 's', content: <Inline space="space.050"><Lozenge appearance={SEV_APPEARANCE[f.severity]}>{cap(f.severity)}</Lozenge>{f.hndl ? <Lozenge appearance="removed">HNDL</Lozenge> : null}</Inline> },
                { key: 'a', content: `${f.algorithm}, ${(PRIMITIVE_LABEL[f.primitive] || f.primitive).toLowerCase()}` },
                { key: 'r', content: (f.recommendation && f.recommendation.replaceWith) || f.replaceWith || '' },
              ] }))}
            />
          ) : null}
        </Stack>
      ) : null}
    </Stack>
  );
}

function ScanResults({ repoId, projectKey, readOnly, demoRepo }) {
  const [d, setD] = useState(null);
  const [error, setError] = useState(null);
  useEffect(() => {
    setD(null); setError(null);
    call('getScan', { repo: repoId, pageSize: 5 }).then(setD).catch((e) => setError(e.message));
  }, [repoId]);
  if (error) return <ErrorBox error={error} />;
  if (!d) return <Spinner label="Loading results" />;
  if (!d.found) return <EmptyState header={`No scan of ${d.display} yet`} description="Start a scan to see results." />;
  return (
    <Stack space="space.200">
      <Tabs id="pq-tabs">
        <TabList>
          <Tab>Overview</Tab>
          <Tab>{`Findings (${d.totals.findings})`}</Tab>
          <Tab>Migration plan</Tab>
          <Tab>Pull request guard</Tab>
          <Tab>CBOM</Tab>
          <Tab>Check a snippet</Tab>
        </TabList>
        <TabPanel><Box xcss={xcss({ paddingTop: 'space.200', width: '100%' })}><Overview d={d} /></Box></TabPanel>
        <TabPanel><Box xcss={xcss({ paddingTop: 'space.200', width: '100%' })}><Findings repoId={repoId} facets={d.facets} /></Box></TabPanel>
        <TabPanel><Box xcss={xcss({ paddingTop: 'space.200', width: '100%' })}><Plan repoId={repoId} projectKey={readOnly ? null : projectKey} /></Box></TabPanel>
        <TabPanel><Box xcss={xcss({ paddingTop: 'space.200', width: '100%' })}><PrGuard repoId={repoId} display={d.repo.display} demoRepo={demoRepo} /></Box></TabPanel>
        <TabPanel><Box xcss={xcss({ paddingTop: 'space.200', width: '100%' })}><Cbom repoId={repoId} /></Box></TabPanel>
        <TabPanel><Box xcss={xcss({ paddingTop: 'space.200', width: '100%' })}><Snippet /></Box></TabPanel>
      </Tabs>
    </Stack>
  );
}

// ------------------------------------------------------------------------------------------------
// Pages

function ProjectPage({ info }) {
  const [repo, setRepo] = useState(info.lastRepo || info.defaultRepo || '');
  const [ref, setRef] = useState('');
  const [active, setActive] = useState(info.lastRepo ? info.lastRepo.replace('/', ':') : null);
  const [job, setJob] = useState(null);
  const [error, setError] = useState(null);
  const [version, setVersion] = useState(0);
  const timer = useRef(null);

  useEffect(() => () => timer.current && clearTimeout(timer.current), []);

  // Pick up a scan that is still queued or running (or failed) while the page was closed.
  useEffect(() => {
    const start = info.lastRepo || info.defaultRepo;
    if (!start) return;
    let cancelled = false;
    call('getScanStatus', { repo: start }).then((s) => {
      if (cancelled || !s) return;
      if (s.state === 'queued' || s.state === 'running') { setJob(s); poll(s.repoId); }
      else if (s.state === 'error' && s.error) setError(s.error);
    }).catch(() => {});
    return () => { cancelled = true; };
  }, []);

  function poll(repoId, tries = 0) {
    timer.current = setTimeout(async () => {
      try {
        const s = await call('getScanStatus', { repo: repoId });
        setJob(s);
        if (s.state === 'done') { setActive(repoId); setVersion((v) => v + 1); setJob(null); return; }
        if (s.state === 'error') { setError(s.error); setJob(null); return; }
        if (tries < 450) poll(repoId, tries + 1);
      } catch (e) { setError(e.message); setJob(null); }
    }, tries < 10 ? 1500 : 4000);
  }

  async function scan(which) {
    setError(null);
    const target = which || repo;
    if (which) setRepo(which);
    try {
      const r = await call('startScan', { repo: target, ref: ref.trim() || undefined });
      setJob({ state: 'queued', phase: r.alreadyRunning ? 'A scan of this repository is already running' : 'Queued', repoId: r.repoId });
      poll(r.repoId);
    } catch (e) { setError(e.message); }
  }

  const scanning = !!job;
  return (
    <Stack space="space.300">
      {!active ? <Text>Find quantum-vulnerable cryptography in a Bitbucket repository, see what is exposed to harvest now, decrypt later, and turn it into a migration plan in this project.</Text> : null}
      <Box xcss={card}>
        <Stack space="space.150">
          <Inline space="space.150" alignBlock="end" shouldWrap>
            <Box xcss={xcss({ minWidth: '340px' })}>
              <Label labelFor="repo">Bitbucket repository</Label>
              <Textfield id="repo" value={repo} onChange={(e) => setRepo(e.target.value)} placeholder="workspace/repository or a bitbucket.org URL" />
            </Box>
            <Box xcss={xcss({ minWidth: '160px' })}>
              <Label labelFor="ref">Branch or commit (optional)</Label>
              <Textfield id="ref" value={ref} onChange={(e) => setRef(e.target.value)} placeholder="main branch" />
            </Box>
            <Button appearance="primary" isDisabled={scanning || !repo.trim()} onClick={() => scan()}>{scanning ? 'Scanning' : 'Scan'}</Button>
            {info.demoRepo && !active && !scanning ? <Button isDisabled={scanning} onClick={() => scan(info.demoRepo)}>Scan the demo repository</Button> : null}
          </Inline>
          {!active || error ? (
            <Text size="small" color="color.text.subtlest">
              {info.hasToken ? 'Private repositories are read with the token a Jira admin saved in PQ Ready settings.' : 'Public repositories work without setup. For private repositories a Jira admin adds a Bitbucket repository access token in PQ Ready settings.'}
              {info.demoRepo ? ` Demo repository: ${info.demoRepo}.` : ''}
            </Text>
          ) : null}
          {info.scannedRepos.length > 1 ? (
            <Inline space="space.100" alignBlock="center" shouldWrap>
              <Text size="small">Scanned before:</Text>
              {info.scannedRepos.slice(-6).reverse().map((r) => <Button key={r} spacing="compact" appearance="subtle" onClick={() => { setRepo(r); setActive(r.replace('/', ':')); }}>{r}</Button>)}
            </Inline>
          ) : null}
        </Stack>
      </Box>
      {scanning ? (
        <Stack space="space.100">
          <ProgressBar isIndeterminate ariaLabel="Scan in progress" />
          <Text>{`${job.phase || 'Working'}${job.files ? `, ${job.files} files` : ''}.`}</Text>
          <Text size="small" color="color.text.subtlest">Repository code is read inside Forge. Only findings, with key material redacted, are stored.</Text>
        </Stack>
      ) : null}
      <ErrorBox error={error} title="Scan failed" />
      {active ? <ScanResults key={`${active}-${version}`} repoId={active} projectKey={info.projectKey} demoRepo={info.demoRepo} /> : (
        !scanning ? <EmptyState header="No repository scanned yet" description="Scan a Bitbucket repository to see where its RSA and elliptic-curve crypto lives, what is exposed to harvest now, decrypt later, and a three-wave migration plan you can create as Jira issues in this project." /> : null
      )}
    </Stack>
  );
}

function PortfolioPage() {
  const [repos, setRepos] = useState(null);
  const [error, setError] = useState(null);
  const [open, setOpen] = useState(null);
  useEffect(() => { call('listRepos').then((r) => setRepos(r.repos)).catch((e) => setError(e.message)); }, []);
  if (error) return <ErrorBox error={error} />;
  if (!repos) return <Spinner label="Loading portfolio" />;
  return (
    <Stack space="space.300">
      <Text>Every repository scanned on this site, newest first. Open PQ Ready from a Jira project to scan and to create migration issues.</Text>
      <DynamicTable
        head={{ cells: [{ key: 'r', content: 'Repository', isSortable: true }, { key: 's', content: 'Readiness', isSortable: true }, { key: 'f', content: 'Findings', isSortable: true }, { key: 'c', content: 'Critical', isSortable: true }, { key: 'h', content: 'Harvest now, decrypt later', isSortable: true }, { key: 'p', content: 'PQ in use', isSortable: true }, { key: 't', content: 'Scanned', isSortable: true }, { key: 'o', content: '' }] }}
        rows={repos.map((r) => ({ key: r.repoId, cells: [
          { key: r.display, content: r.display },
          { key: r.score ?? -1, content: r.score === undefined ? r.state : <Inline space="space.100" alignBlock="center"><Text>{`${r.score} / 100`}</Text><Lozenge appearance={verdict(r.score).appearance}>{verdict(r.score).text}</Lozenge></Inline> },
          { key: r.total ?? -1, content: r.total === undefined ? '' : String(r.total) },
          { key: r.critical ?? -1, content: r.critical === undefined ? '' : String(r.critical) },
          { key: r.hndl ?? -1, content: r.hndl === undefined ? '' : String(r.hndl) },
          { key: r.pq ?? -1, content: r.pq === undefined ? '' : String(r.pq) },
          { key: r.scannedAt || '', content: r.scannedAt ? when(r.scannedAt) : '' },
          { key: 'o', content: r.score !== undefined ? <Button spacing="compact" onClick={() => setOpen(r.repoId)}>Open</Button> : '' },
        ] }))}
        emptyView={<EmptyState header="No repositories scanned yet" description="Open PQ Ready from any Jira project page to run the first scan." />}
      />
      {open ? (
        <Stack space="space.200">
          <Heading as="h2" size="medium">{open.replace(':', '/')}</Heading>
          <ScanResults key={open} repoId={open} readOnly />
        </Stack>
      ) : null}
    </Stack>
  );
}

function SettingsPage({ info }) {
  const [s, setS] = useState(null);
  const [error, setError] = useState(null);
  const [msg, setMsg] = useState(null);
  const [token, setToken] = useState('');
  const [warning, setWarning] = useState(null);
  const [testRepo, setTestRepo] = useState('');
  const [defaultRepo, setDefaultRepo] = useState('');
  const [maxFiles, setMaxFiles] = useState('1200');
  const [busy, setBusy] = useState(false);
  const [confirmWipe, setConfirmWipe] = useState(false);

  const load = () => call('getSettings').then((x) => { setS(x); setDefaultRepo(x.defaultRepo || ''); setMaxFiles(String(x.maxFiles)); }).catch((e) => setError(e.message));
  useEffect(() => { load(); }, []);

  async function run(fn, ok) {
    setBusy(true); setError(null); setMsg(null); setWarning(null);
    try { await fn(); setMsg(ok); await load(); } catch (e) { setError(e.message); }
    setBusy(false);
  }

  if (!info.isAdmin) return <SectionMessage appearance="warning" title="Administrators only"><Text>Only Jira administrators can change PQ Ready settings.</Text></SectionMessage>;
  if (error && !s) return <ErrorBox error={error} />;
  if (!s) return <Spinner label="Loading settings" />;
  return (
    <Stack space="space.300">
      <ErrorBox error={error} />
      {msg ? <SectionMessage appearance="success"><Text>{msg}</Text></SectionMessage> : null}

      <Box xcss={card}>
        <Stack space="space.150">
          <Heading as="h2" size="medium">Bitbucket access</Heading>
          {s.legacyTokenRemoved ? <SectionMessage appearance="warning"><Text>The personal Atlassian API token saved earlier was removed, because PQ Ready no longer accepts personal account credentials. Add a Bitbucket repository access token to scan private repositories again.</Text></SectionMessage> : null}
          <Text>{s.hasToken ? `A Bitbucket access token is saved (since ${when(s.tokenSavedAt)}). It is stored encrypted and never shown again.` : 'No token saved. Public repositories still work, within Bitbucket limits for anonymous access (60 requests per hour).'}</Text>
          <Text size="small">For private repositories, paste a Bitbucket repository, project or workspace access token with read-only scope (Repositories: Read, repository:read). This is NOT your personal Atlassian API token or password: PQ Ready never asks for those.</Text>
          <Text size="small">To create one in Bitbucket: open the repository, go to Repository settings &gt; Access tokens, select Create access token, tick only Repositories: Read and copy the token (it starts with ATCTT).</Text>
          <SectionMessage appearance="warning"><Text>Anyone who can open PQ Ready in this site can scan every repository this token can read.</Text></SectionMessage>
          {warning ? <SectionMessage appearance="warning"><Text>{warning}</Text></SectionMessage> : null}
          <Box xcss={xcss({ maxWidth: '520px' })}>
            <Stack space="space.100">
              <Box><Label labelFor="t-token">Repository, project or workspace access token</Label><Textfield id="t-token" type="password" value={token} onChange={(e) => setToken(e.target.value)} autoComplete="off" /></Box>
              <Box><Label labelFor="t-test">Test against repository (recommended)</Label><Textfield id="t-test" value={testRepo} onChange={(e) => setTestRepo(e.target.value)} placeholder="workspace/repository" /></Box>
              <Box><ButtonGroup>
                <Button appearance="primary" isDisabled={busy || !token.trim()} onClick={() => run(async () => { const r = await call('saveBitbucketCredential', { token, testRepo: testRepo.trim() || undefined }); setToken(''); if (r && r.warning) setWarning(r.warning); return r; }, 'Token saved.')}>Save token</Button>
                {s.hasToken ? <Button appearance="danger" isDisabled={busy} onClick={() => run(() => call('deleteBitbucketCredential'), 'Token removed.')}>Remove token</Button> : null}
              </ButtonGroup></Box>
            </Stack>
          </Box>
        </Stack>
      </Box>

      <Box xcss={card}>
        <Stack space="space.150">
          <Heading as="h2" size="medium">Scanning</Heading>
          <Box xcss={xcss({ maxWidth: '520px' })}>
            <Stack space="space.100">
              <Box><Label labelFor="s-repo">Default repository</Label><Textfield id="s-repo" value={defaultRepo} onChange={(e) => setDefaultRepo(e.target.value)} placeholder="workspace/repository" /></Box>
              <Box><Label labelFor="s-max">File limit per scan (50 to 1200)</Label><Textfield id="s-max" value={maxFiles} onChange={(e) => setMaxFiles(e.target.value)} /></Box>
              <Box><Button isDisabled={busy} onClick={() => run(() => call('saveSettings', { defaultRepo, maxFiles: Number(maxFiles) }), 'Settings saved.')}>Save settings</Button></Box>
            </Stack>
          </Box>
          <Text size="small" color="color.text.subtlest">Files over 512 KB, binaries and lockfiles are skipped and listed in each scan, never silently dropped.</Text>
        </Stack>
      </Box>

      <Box xcss={card}>
        <Stack space="space.150">
          <Heading as="h2" size="medium">Stored results</Heading>
          <Text>Delete every scan, migration plan and Jira issue mapping PQ Ready has stored on this site. Settings and the saved token stay. Jira issues PQ Ready created stay too, because they are ordinary Jira issues. A later sync creates them again, so delete the old ones in Jira first.</Text>
          {confirmWipe ? (
            <Box><ButtonGroup>
              <Button appearance="danger" isDisabled={busy} onClick={() => run(async () => { const r = await call('deleteStoredResults'); setConfirmWipe(false); return r; }, 'Stored results deleted.')}>Yes, delete stored results</Button>
              <Button isDisabled={busy} onClick={() => setConfirmWipe(false)}>Cancel</Button>
            </ButtonGroup></Box>
          ) : (
            <Box><Button isDisabled={busy} onClick={() => setConfirmWipe(true)}>Delete stored results</Button></Box>
          )}
        </Stack>
      </Box>
    </Stack>
  );
}

function App() {
  const context = useProductContext();
  const [info, setInfo] = useState(null);
  const [error, setError] = useState(null);
  useEffect(() => { call('getContextInfo').then(setInfo).catch((e) => setError(e.message)); }, []);
  if (error) return <ErrorBox error={error} title="PQ Ready could not start" />;
  if (!info || !context) return <Spinner label="Loading PQ Ready" />;
  const moduleKey = context.moduleKey || info.moduleKey;
  if (moduleKey === 'pq-settings') return <SettingsPage info={info} />;
  if (moduleKey === 'pq-portfolio') return <PortfolioPage />;
  return <ProjectPage info={{ ...info, projectKey: info.projectKey || (context.extension && context.extension.project && context.extension.project.key) }} />;
}

ForgeReconciler.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
