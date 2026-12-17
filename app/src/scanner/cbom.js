// CycloneDX 1.6 CBOM export. One cryptographic-asset component per distinct (algorithm, primitive),
// with every location recorded under evidence.occurrences.
// Spec: https://cyclonedx.org/docs/1.6/json/#components_items_cryptoProperties
import { stableHash } from './util.js';

function bitsOf(alg) {
  const m = /RSA[^\d]*(\d{3,5})|DH-(\d{3,5})/.exec(alg);
  return m ? Number(m[1] || m[2]) : null;
}

/** NIST SP 800-57 classical security strength. null when unknown. */
function classicalLevel(alg) {
  const b = bitsOf(alg);
  if (b) return b >= 15360 ? 256 : b >= 7680 ? 192 : b >= 3072 ? 128 : b >= 2048 ? 112 : 80;
  if (/P-256|X25519|Ed25519|secp256k1/.test(alg)) return 128;
  if (/P-384|X448|Ed448/.test(alg)) return 192;
  if (/P-521/.test(alg)) return 256;
  if (/AES-128/.test(alg)) return 128;
  if (/3DES/.test(alg)) return 112;
  if (/^DES|RC4|MD5|SHA-1/.test(alg)) return 0;
  return null;
}

const PQ_LEVEL = { 'mlkem768x25519-sha256': 3, 'ML-KEM-512': 1, 'ML-KEM-768': 3, 'ML-KEM-1024': 5, 'ML-DSA-44': 2, 'ML-DSA-65': 3, 'ML-DSA-87': 5, X25519MLKEM768: 3, SecP256r1MLKEM768: 3, SecP384r1MLKEM1024: 5 };

function cdxPrimitive(f) {
  const a = f.algorithm;
  switch (f.primitive) {
    case 'key-exchange': return /RSA/.test(a) ? 'pke' : /KEM/.test(a) ? 'kem' : 'key-agree';
    case 'encryption':
      if (/RSA/.test(a)) return 'pke';
      if (/RC4/.test(a)) return 'stream-cipher';
      return 'block-cipher';
    case 'signature': return 'signature';
    case 'hash': return 'hash';
    case 'key-material':
    case 'certificate':
      return /DH|X25519|X448/.test(a) ? 'key-agree' : 'signature';
    default: return 'other';
  }
}

function cryptoFunctions(f) {
  if (/keygen/.test(f.ruleId)) return ['keygen'];
  switch (f.primitive) {
    case 'key-exchange': return ['keyderive'];
    case 'encryption': return ['encrypt', 'decrypt'];
    case 'signature': return ['sign', 'verify'];
    case 'hash': return ['digest'];
    default: return ['unknown'];
  }
}

function curveOf(alg) {
  const m = /(P-256|P-384|P-521|P-224|secp256k1|X25519|X448|Ed25519|Ed448|brainpool\w+)/.exec(alg);
  return m ? m[1] : undefined;
}

function assetFor(f) {
  if (f.primitive === 'protocol' || (f.ruleId.startsWith('tls-') && f.primitive !== 'hash') || f.ruleId === 'aws-elb-policy' || f.ruleId.startsWith('ssh-classical')) {
    const isSsh = f.ruleId.startsWith('ssh-');
    const v = /(SSLv3|TLSv1\.1|TLSv1)/.exec(f.algorithm);
    const pp = { type: isSsh ? 'ssh' : 'tls' };
    if (v) pp.version = v[1].replace('TLSv', '').replace('SSLv', 'ssl');
    return { assetType: 'protocol', protocolProperties: pp };
  }
  if (f.primitive === 'certificate') {
    return {
      assetType: 'certificate',
      certificateProperties: { subjectPublicKeyRef: undefined, certificateFormat: 'X.509', certificateExtension: f.ruleId === 'certificate-file' ? (/\.(\w+)$/.exec(f.path) || [, 'der'])[1].toLowerCase() : 'pem' },
    };
  }
  if (f.primitive === 'key-material') {
    const priv = /private|keystore/.test(f.ruleId);
    return {
      assetType: 'related-crypto-material',
      relatedCryptoMaterialProperties: { type: priv ? 'private-key' : 'public-key', size: bitsOf(f.algorithm) || undefined, format: f.language === 'pem' || f.ruleId.startsWith('pem-') ? 'PEM' : undefined },
    };
  }
  const ap = {
    primitive: cdxPrimitive(f),
    curve: curveOf(f.algorithm),
    cryptoFunctions: cryptoFunctions(f),
    executionEnvironment: 'software-plain-ram',
    classicalSecurityLevel: classicalLevel(f.algorithm) ?? undefined,
    nistQuantumSecurityLevel: f.threat === 'shor-broken' ? 0 : f.threat === 'classically-weak' ? 0 : 1,
  };
  if (/ECB/.test(f.algorithm)) ap.mode = 'ecb';
  const bits = bitsOf(f.algorithm);
  if (bits) ap.parameterSetIdentifier = String(bits);
  return { assetType: 'algorithm', algorithmProperties: ap };
}

function clean(o) {
  if (Array.isArray(o)) return o.map(clean);
  if (o && typeof o === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(o)) if (v !== undefined) out[k] = clean(v);
    return out;
  }
  return o;
}

function uuidFrom(seed) {
  const h = stableHash(seed, 32);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-5${h.slice(13, 16)}-${((parseInt(h[16], 16) & 3) | 8).toString(16)}${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

/**
 * @param {any[]} findings
 * @param {{repo?: string, commit?: string, timestamp?: string, toolVersion?: string, pqSignals?: any[]}} [meta]
 */
export function toCBOM(findings, meta = {}) {
  const groups = new Map();
  for (const f of findings || []) {
    const k = `${f.algorithm}|${f.primitive}|${f.threat}`;
    if (!groups.has(k)) groups.set(k, []);
    groups.get(k).push(f);
  }
  const components = [];
  for (const [k, fs] of groups) {
    const f = fs[0];
    const ref = `crypto-${stableHash(k, 12)}`;
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': ref,
      name: f.algorithm,
      description: `${f.primitive}, ${f.threat}${f.hndl ? ', harvest-now-decrypt-later exposure' : ''}`,
      cryptoProperties: assetFor(f),
      evidence: {
        occurrences: fs.map((x) => ({ location: x.path, line: x.line, additionalContext: `${x.ruleId}; ${x.context}; ${x.severity}` })),
      },
      properties: [
        { name: 'pq-ready:threat', value: f.threat },
        { name: 'pq-ready:hndl', value: String(fs.some((x) => x.hndl)) },
        { name: 'pq-ready:maxSeverity', value: ['critical', 'high', 'medium', 'low'].find((s) => fs.some((x) => x.severity === s)) },
        { name: 'pq-ready:recommendation', value: f.recommendation.replaceWith },
      ],
    });
  }
  // Post-quantum assets already present (from scan result pqSignals) are inventory too.
  const pqGroups = new Map();
  for (const s of meta.pqSignals || []) {
    if (!pqGroups.has(s.algorithm)) pqGroups.set(s.algorithm, []);
    pqGroups.get(s.algorithm).push(s);
  }
  for (const [alg, ss] of pqGroups) {
    const name = alg.replace(/ \(.*\)$/, '');
    const kem = /KEM|Kyber/i.test(alg);
    const lib = /library/i.test(alg);
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': `crypto-pq-${stableHash(alg, 12)}`,
      name: alg,
      description: 'post-quantum or hybrid algorithm already in use',
      cryptoProperties: lib
        ? { assetType: 'algorithm', algorithmProperties: { primitive: 'other', cryptoFunctions: ['unknown'] } }
        : (() => {
            const prim = /kem|kyber|sntrup/i.test(name) ? 'kem' : 'signature';
            const fns = prim === 'kem' ? ['encapsulate', 'decapsulate'] : prim === 'key-agree' ? ['keyderive'] : ['sign', 'verify'];
            return { assetType: 'algorithm', algorithmProperties: { primitive: prim, parameterSetIdentifier: (/-(\d{2,4})$/.exec(name) || [])[1], cryptoFunctions: fns, nistQuantumSecurityLevel: PQ_LEVEL[name] } };
          })(),
      evidence: { occurrences: ss.map((s) => ({ location: s.path, line: s.line, additionalContext: `${s.ruleId}; ${s.context}` })) },
      properties: [{ name: 'pq-ready:pq', value: 'true' }],
    });
  }

  const ts = meta.timestamp || new Date().toISOString();
  const seed = `${meta.repo || ''}|${meta.commit || ''}|${(findings || []).map((f) => f.id).join(',')}`;
  const bom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${uuidFrom(seed)}`,
    version: 1,
    metadata: {
      timestamp: ts,
      tools: { components: [{ type: 'application', name: 'PQ Ready', version: meta.toolVersion || '0.1.0' }] },
      component: { type: 'application', 'bom-ref': 'scanned-repo', name: meta.repo || 'repository', version: meta.commit || undefined },
    },
    components,
  };
  return clean(bom);
}
