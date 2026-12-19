// Runs the Forge CLI's own checks without a login: manifest schema validation, the client-side
// linters of `forge lint` (handlers, permissions, egress, timeouts) and the node + UI Kit bundlers.
// `forge lint` itself refuses to start without `forge login`; this script calls the same packages.
//
// Usage (from app/): node scripts/forge-offline-check.mjs
// Needs the global CLI (npm i -g @forge/cli). Runs on Node 22 even where the forge command refuses it.
// Nothing is uploaded or deployed. Server-side lint rules still need `forge lint` after login.
import { execSync } from 'node:child_process';
import { readFileSync, realpathSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { createRequire } from 'node:module';

// The CLI folder: FORGE_CLI_DIR if set, else found from the `forge` command on PATH.
const cliDir = process.env.FORGE_CLI_DIR
  || join(realpathSync(execSync('command -v forge', { encoding: 'utf8', shell: '/bin/sh' }).trim()), '..', '..', '..');
const root = join(cliDir, 'node_modules');
const req = createRequire(join(root, 'noop.js'));
const cliVersion = JSON.parse(readFileSync(join(root, '..', 'package.json'), 'utf8')).version;
const manifestPkg = req('@forge/manifest');
const manifestVersion = JSON.parse(readFileSync(join(root, '@forge', 'manifest', 'package.json'), 'utf8')).version;
console.log(`Forge CLI ${cliVersion}, @forge/manifest ${manifestVersion}`);

const quiet = new Proxy({}, { get: () => () => {} });
let failed = false;

// 1. Manifest schema and validators.
const v = await manifestPkg.validate(false);
console.log(`Manifest valid: ${v.success}`);
// The local @forge/manifest schema (13.11.0) predates app.rovo, which the server requires for
// rovo:mcp apps from 5 Jan 2027 and `forge lint` accepts. Ignore only that one stale rule.
const stale = (e) => /additional property 'rovo'/.test(e.message || '');
for (const e of (v.errors || []).filter((e) => !stale(e))) {
  console.log(`  ${e.level || 'error'}: ${e.message}`);
  if ((e.level || 'error') === 'error') failed = true;
}

// 2. Client-side linters, exactly as `forge lint` builds them.
const shared = req('@forge/cli-shared');
const lint = req('@forge/lint');
const yaml = req('yaml');
const reader = new shared.FileSystemReader();
const manifest = yaml.parse(readFileSync('manifest.yml', 'utf8'));
const exclude = [...(await shared.listGitIgnoreFiles(reader)), '.git', 'node_modules'];
const files = await reader.recursiveReadDir('./src', exclude);
const statsig = new Proxy({}, { get: (_, k) => async () => (k === 'getDeprecatedRuntimes' ? [] : false) });
const results = await lint.lint(files, manifest, 'development', quiet, statsig, { linter: { mode: 'client-side' } });
const count = lint.problemCount(results);
for (const r of results) for (const p of [...r.errors, ...r.warnings]) console.log(`  ${r.file}:${p.line} ${p.message}`);
console.log(`Lint: ${count.errors} errors, ${count.warnings} warnings`);
if (count.errors || count.warnings) failed = true;

// 3. Bundle the function handlers and the UI Kit resource (local temp dirs only).
const bundler = await import(join(root, '@forge', 'bundler', 'out', 'index.js'));
const cfg = new shared.ConfigFile(reader, new shared.FileSystemWriter());
const handlers = await cfg.getAppHandlers();
const node = await bundler
  .getNodeBundler(quiet, bundler.getWrapperProvider({ fileSystemReader: reader }), cfg)
  .bundle({ appDirectory: process.cwd(), entryPoints: bundler.getEntryPoints(handlers) });
console.log(`Node bundle: ${handlers.length} handlers, ${node.metadata.jsFiles} JS files, esm ${node.metadata.esm}`);
const ui = await new bundler.NativeUIBundler(quiet).bundleResources(await cfg.getResources(['nativeUI']));
console.log(`UI Kit bundle: ${ui.nativeUiBundlesDetails.map((d) => d.key).join(', ')}`);
for (const dir of [node.outputDir, ...ui.nativeUiBundlesDetails.map((d) => d.path)]) rmSync(dir, { recursive: true, force: true });

console.log(failed ? 'RESULT: problems found' : 'RESULT: clean');
process.exit(failed ? 1 : 0);
