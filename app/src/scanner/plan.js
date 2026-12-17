// Turn findings into a 3-wave migration plan. One PlanItem = one actionable change in one module.
import { moduleOf } from './score.js';
import { slug } from './util.js';

const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1 };
const PRIORITY = { 4: 'Highest', 3: 'High', 2: 'Medium', 1: 'Low' };
const EFFORT_RANK = { S: 1, M: 2, L: 3 };
const EFFORT_NAME = { 1: 'S', 2: 'M', 3: 'L' };

/** Which kind of change a finding needs. */
export function changeFamily(f) {
  const r = f.ruleId;
  if (r === 'pem-private-key' || r === 'keystore-file') return 'key-material';
  if (r === 'legacy-crypto-dependency') return 'dependency';
  if (r.startsWith('ssh-') && r !== 'ssh-public-key' && r !== 'ssh-keygen' && r !== 'ssh-host-key' && r !== 'ssh-legacy-hostkey') return 'ssh-config';
  if (r === 'ssh-public-key' || r === 'ssh-keygen' || r === 'ssh-host-key' || r === 'ssh-legacy-hostkey' || r === 'paramiko-key') return 'ssh-keys';
  if (r.startsWith('tls-') || r === 'aws-elb-policy') return 'tls-config';
  if (r === 'jwt-asymmetric') return 'jwt';
  if (r === 'kms-classical-key') return f.primitive === 'encryption' ? 'kms-encrypt' : 'kms';
  if (f.primitive === 'certificate' || r === 'cert-weak-signature-hash' || r === 'openssl-cnf-defaults') return 'certificates';
  if (f.primitive === 'hash') return 'hash';
  if (r === 'aes-128') return 'aes-128';
  if (f.threat === 'classically-weak' && f.primitive === 'encryption') return 'cipher';
  if (f.primitive === 'key-exchange') return 'key-exchange';
  if (f.primitive === 'encryption') return 'pke';
  return 'signature';
}

/** Wave rules (see README): 1 = HNDL now, 2 = authenticity, 3 = hygiene and non-production. */
export function waveOf(f) {
  const fam = changeFamily(f);
  const prod = f.context === 'production';
  if (!prod) return 3;
  if (f.confidence === 'low') return 3;
  if (fam === 'key-material') return 1; // a committed private key is an incident today
  if (f.hndl) return 1;
  if (f.threat === 'classically-weak' && (f.primitive === 'encryption' || f.primitive === 'protocol') && fam !== 'ssh-keys') return 1;
  if (fam === 'hash' || fam === 'aes-128' || fam === 'dependency') return 3;
  return 2;
}

const WAVES = {
  1: {
    title: 'Wave 1: stop harvest-now-decrypt-later exposure',
    rationale:
      'Production key exchange and public-key encryption protect confidentiality. Anything sent or stored with them today can be recorded and decrypted once a cryptographically relevant quantum computer exists, so these come first. Committed private keys and ciphers that are already broken classically are included because they are exploitable now.',
  },
  2: {
    title: 'Wave 2: signatures, certificates and tokens',
    rationale:
      'Signatures, certificates and JWTs protect authenticity. They cannot be attacked retroactively, but long-lived keys and PKI take the longest to change, so they need agility and a migration path before NIST IR 8547 deprecation dates.',
  },
  3: {
    title: 'Wave 3: hygiene, tests and non-production code',
    rationale:
      'Weak hashes, AES-128 on long-lived data, legacy crypto dependencies, and anything in tests, vendored code or docs. Low effort, low urgency, and it keeps future scans clean.',
  },
};

function algList(fs) {
  const algs = [...new Set(fs.map((f) => f.algorithm.split(' (')[0]))];
  return algs.length > 3 ? `${algs.slice(0, 3).join(', ')} and ${algs.length - 3} more` : algs.join(', ');
}

function titleFor(fam, mod, fs) {
  const a = algList(fs);
  switch (fam) {
    case 'tls-config': return `Enable hybrid X25519MLKEM768 and modern TLS in ${mod}`;
    case 'key-exchange': return `Move ${a} key exchange in ${mod} to ML-KEM-768 (hybrid X25519MLKEM768)`;
    case 'pke': return `Replace RSA encryption in ${mod} with ML-KEM-768 + AES-256-GCM`;
    case 'signature': return `Plan ML-DSA-65 migration for ${a} signatures in ${mod}`;
    case 'jwt': return `Add algorithm agility to JWT signing in ${mod} (${a})`;
    case 'certificates': return `Inventory certificates in ${mod} and prepare PQ issuance`;
    case 'key-material': return `Remove committed private keys from ${mod} and rotate them`;
    case 'ssh-config': return `Enable mlkem768x25519-sha256 SSH key exchange in ${mod}`;
    case 'ssh-keys': return `Rotate legacy SSH keys in ${mod}`;
    case 'kms': return `Create ML-DSA KMS signing keys to replace ${a} in ${mod}`;
    case 'kms-encrypt': return `Move ${a} KMS encryption keys in ${mod} to symmetric AES-256 KMS keys`;
    case 'hash': return `Replace ${a} in ${mod} with SHA-256 or SHA-3`;
    case 'cipher': return `Replace ${a} in ${mod} with AES-256-GCM`;
    case 'aes-128': return `Use AES-256 for long-lived data in ${mod}`;
    case 'dependency': return `Replace legacy crypto dependencies in ${mod}`;
    default: return `Review ${a} in ${mod}`;
  }
}

function describe(fam, fs) {
  const lines = [];
  const seen = new Set();
  for (const f of fs) {
    const rec = f.recommendation;
    if (seen.has(rec.replaceWith)) continue;
    seen.add(rec.replaceWith);
    lines.push(`**Why:** ${rec.notes}`);
    lines.push('');
    lines.push(`**Replace with:** ${rec.replaceWith}${rec.hybrid ? `  \n**Transition:** ${rec.hybrid}` : ''}`);
    lines.push('');
  }
  lines.push(`**Locations (${fs.length}):**`);
  for (const f of fs.slice(0, 20)) lines.push(`- \`${f.path}:${f.line}\` ${f.algorithm} (${f.severity}${f.hndl ? ', HNDL' : ''}${f.context !== 'production' ? ', ' + f.context : ''})`);
  if (fs.length > 20) lines.push(`- and ${fs.length - 20} more`);
  lines.push('');
  const refs = [...new Set(fs.flatMap((f) => f.recommendation.references))];
  lines.push(`**References:** ${refs.join(', ')}`);
  return lines.join('\n');
}

/**
 * @param {import('./index.js').Finding[]} findings
 * @param {{maxItemsPerWave?: number}} [opts]
 */
export function buildMigrationPlan(findings, opts = {}) {
  const groups = new Map();
  for (const f of findings || []) {
    const wave = waveOf(f);
    const fam = changeFamily(f);
    const mod = moduleOf(f.path);
    const key = `pq-w${wave}-${fam}-${slug(mod)}`;
    if (!groups.has(key)) groups.set(key, { key, wave, fam, mod, fs: [] });
    groups.get(key).fs.push(f);
  }

  const waves = [1, 2, 3].map((w) => ({ wave: w, title: WAVES[w].title, rationale: WAVES[w].rationale, items: [] }));
  for (const g of groups.values()) {
    const fs = g.fs.sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity] || a.path.localeCompare(b.path) || a.line - b.line);
    const maxSev = Math.max(...fs.map((f) => SEV_RANK[f.severity]));
    let eff = Math.max(...fs.map((f) => EFFORT_RANK[f.effort] || 2));
    const fileCount = new Set(fs.map((f) => f.path)).size;
    if (fileCount > 5 && eff < 3) eff++;
    const labels = ['pq-ready', `pq-wave-${g.wave}`, `pq-${g.fam}`];
    if (fs.some((f) => f.hndl)) labels.push('pq-hndl');
    waves[g.wave - 1].items.push({
      key: g.key,
      title: titleFor(g.fam, g.mod, fs),
      description: describe(g.fam, fs),
      findingIds: fs.map((f) => f.id),
      priority: PRIORITY[maxSev],
      effort: EFFORT_NAME[eff],
      labels,
    });
  }
  const PR = { Highest: 4, High: 3, Medium: 2, Low: 1 };
  for (const w of waves) {
    w.items.sort((a, b) => PR[b.priority] - PR[a.priority] || b.findingIds.length - a.findingIds.length || a.key.localeCompare(b.key));
    if (opts.maxItemsPerWave) w.items = w.items.slice(0, opts.maxItemsPerWave);
  }
  return { waves };
}
