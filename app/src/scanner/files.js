// File triage: language detection, context classification, skip rules.

const EXT_LANG = {
  js: 'js', mjs: 'js', cjs: 'js', jsx: 'js',
  ts: 'ts', tsx: 'ts', mts: 'ts', cts: 'ts',
  py: 'py', pyi: 'py',
  java: 'java', kt: 'kotlin', kts: 'kotlin', scala: 'java', groovy: 'java',
  go: 'go',
  cs: 'cs',
  rb: 'rb',
  php: 'php',
  rs: 'rust',
  c: 'c', h: 'c', cc: 'c', cpp: 'c', cxx: 'c', hpp: 'c', hh: 'c', m: 'c', mm: 'c',
  swift: 'swift',
  sh: 'shell', bash: 'shell', zsh: 'shell', ps1: 'shell',
  conf: 'config', cnf: 'config', cfg: 'config', ini: 'config', properties: 'config', env: 'config',
  yaml: 'yaml', yml: 'yaml',
  json: 'json', jsonc: 'json',
  toml: 'toml',
  xml: 'xml',
  tf: 'terraform', hcl: 'terraform', tfvars: 'terraform',
  pem: 'pem', crt: 'pem', cer: 'pem', key: 'pem', pub: 'pem', csr: 'pem',
  md: 'docs', mdx: 'docs', rst: 'docs', txt: 'docs', adoc: 'docs',
};

const NAME_LANG = {
  dockerfile: 'shell', makefile: 'shell', jenkinsfile: 'java', vagrantfile: 'rb',
  authorized_keys: 'pem', known_hosts: 'pem', id_rsa: 'pem', id_dsa: 'pem', id_ecdsa: 'pem', id_ed25519: 'pem',
  sshd_config: 'config', ssh_config: 'config', 'openssl.cnf': 'config',
  'package.json': 'manifest', 'requirements.txt': 'manifest', 'pyproject.toml': 'manifest',
  'pipfile': 'manifest', 'setup.py': 'py', 'cargo.toml': 'manifest', 'go.mod': 'manifest',
  'pom.xml': 'manifest', 'build.gradle': 'manifest', 'build.gradle.kts': 'manifest', 'gemfile': 'manifest',
  'composer.json': 'manifest', '.htaccess': 'config', 'httpd.conf': 'config', 'nginx.conf': 'config',
};

const LOCKFILES = new Set([
  'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lockb', 'cargo.lock', 'go.sum',
  'poetry.lock', 'pipfile.lock', 'composer.lock', 'gemfile.lock', 'packages.lock.json', 'uv.lock',
]);

const BINARY_EXT = new Set([
  'png', 'jpg', 'jpeg', 'gif', 'webp', 'ico', 'bmp', 'tiff', 'svgz', 'psd', 'pdf', 'zip', 'gz', 'tgz', 'bz2', 'xz',
  '7z', 'rar', 'tar', 'jar', 'war', 'ear', 'class', 'so', 'dylib', 'dll', 'exe', 'bin', 'o', 'a', 'lib', 'obj',
  'woff', 'woff2', 'ttf', 'otf', 'eot', 'mp3', 'mp4', 'mov', 'avi', 'webm', 'wav', 'ogg', 'flac', 'pyc', 'pyo',
  'wasm', 'node', 'sqlite', 'db', 'parquet', 'avro', 'lockb', 'ds_store',
]);

/** Binary containers that almost always hold key material. Flagged by path alone. */
export const KEYSTORE_EXT = new Set(['p12', 'pfx', 'jks', 'keystore', 'bks', 'p8']);

/** Certificate files that may be binary DER. Inventoried as certificates, not as private keys. */
export const CERT_BINARY_EXT = new Set(['der', 'cer']);

export const DEFAULT_MAX_FILE_BYTES = 1024 * 1024;

function basename(path) {
  const i = path.lastIndexOf('/');
  return (i >= 0 ? path.slice(i + 1) : path).toLowerCase();
}

export function extOf(path) {
  const b = basename(path);
  const i = b.lastIndexOf('.');
  return i > 0 ? b.slice(i + 1) : '';
}

const TEMPLATE_SUFFIX = /\.(?:dist|default|sample|example|template|tmpl|tpl|j2|erb|in|orig)$/i;

/** Returns the scanner language for a path, or 'text' when unknown. */
export function detectLanguage(path) {
  const b = basename(path);
  if (NAME_LANG[b]) return NAME_LANG[b];
  if (/^requirements.*\.txt$/.test(b)) return 'manifest';
  if (/^dockerfile/.test(b)) return 'shell';
  if (/^(nginx|httpd|apache2?|ssl|default)[\w.-]*\.conf$/.test(b) || /sites-(available|enabled)\//.test(path)) return 'config';
  if (/^id_(rsa|dsa|ecdsa|ed25519)(\.pub)?$/.test(b)) return 'pem';
  const ext = extOf(path);
  if (EXT_LANG[ext]) return EXT_LANG[ext];
  // openssl.cnf.dist, nginx.conf.j2: the language is that of the name without the suffix.
  return TEMPLATE_SUFFIX.test(b) ? detectLanguage(path.replace(TEMPLATE_SUFFIX, '')) : 'text';
}

const VENDOR_RE = /(^|\/)(node_modules|vendor|third[_-]party|external|bower_components|\.venv|venv|site-packages|Pods|Carthage|deps|_vendor|jspm_packages)\//i;
const TEST_RE = /(^|\/)(tests?|__tests__|spec|specs|testdata|test-data|fixtures?|__fixtures__|mocks?|__mocks__|e2e|testing|src\/test)\//i;
const TEST_FILE_RE = /(\.(test|spec)\.[a-z]+$)|(_test\.(go|py|rb)$)|(^test_[^/]*\.py$)|((^|\/)Test[A-Z][^/]*\.java$)|([A-Za-z]Tests?\.(java|kt|cs)$)|(_spec\.rb$)/;
const DOCS_RE = /(^|\/)(docs?|documentation|examples?|samples?|demo-docs|website\/content)\//i;

/** production | test | vendor | docs, from path heuristics only. */
export function classifyContext(path) {
  const p = path.replace(/\\/g, '/');
  if (VENDOR_RE.test(p)) return 'vendor';
  if (TEST_RE.test(p) || TEST_FILE_RE.test(basename(p)) || TEST_FILE_RE.test(p)) return 'test';
  if (DOCS_RE.test(p)) return 'docs';
  const lang = detectLanguage(p);
  if (lang === 'docs') return 'docs';
  return 'production';
}

/**
 * Decide whether to skip a file before any rule runs.
 * Returns a reason string, or null to scan.
 */
export function skipReason(path, content, maxBytes = DEFAULT_MAX_FILE_BYTES) {
  if (typeof content !== 'string') return 'no-content';
  const p = path.replace(/\\/g, '/');
  if (/(^|\/)\.git\//.test(p)) return 'vcs';
  const b = basename(p);
  if (LOCKFILES.has(b)) return 'lockfile';
  const ext = extOf(p);
  if (BINARY_EXT.has(ext)) return 'binary';
  if (content.length > maxBytes) return 'too-large';
  if (/\.d\.[cm]?ts$/.test(b)) return 'type-declarations';
  if (/\.min\.(js|css|mjs)$|\.map$|\.bundle\.js$|-bundle\.js$|\.chunk\.js$/.test(b)) return 'minified';
  const head = content.slice(0, 8000);
  if (head.indexOf('\u0000') !== -1) return 'binary';
  if (content.length > 4000) {
    let newlines = 0;
    for (let i = 0; i < content.length; i++) if (content.charCodeAt(i) === 10) newlines++;
    if (content.length / (newlines + 1) > 600) return 'minified';
  }
  return null;
}
