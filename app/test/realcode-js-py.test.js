// Shapes seen in real JavaScript and Python code: names imported from a library, algorithm names in
// lists and tables, and PEM header strings without a key. Every rule has a positive and a negative.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { scanFiles } from '../src/scanner/index.js';

const scan = (path, content) => scanFiles([{ path, content }]).findings;
const brief = (fs) => fs.map((f) => `${f.line} ${f.ruleId} ${f.algorithm} ${f.severity}`);
const PYCA = 'from cryptography.hazmat.primitives';

/** [name, path, code, expected findings]. An empty list is a negative. */
const CASES = [
  // JWT algorithm names
  ['a JWT list gives one finding per algorithm type', 'src/a.js', "const ALGS = ['RS256', 'RS384', 'RS512', 'ES256', 'ES384', 'HS256', 'none'];\n",
    ['1 jwt-asymmetric RSA (JWT RS256) medium', '1 jwt-asymmetric ECDSA P-256 (JWT ES256) medium']],
  ['a multi-line JWT table is reported once per type', 'app/a.py', 'ALGS = {\n    "RS256": Rsa(Rsa.SHA256),\n    "RS384": Rsa(Rsa.SHA384),\n    "EdDSA": Okp(),\n}\n',
    ['2 jwt-asymmetric RSA (JWT RS256) medium', '4 jwt-asymmetric Ed25519 (JWT EdDSA) medium']],
  ['enum members count once', 'app/a.py', 'class Alg(str, Enum):\n    RS256 = "RS256"\n    RS384 = "RS384"\n', ['2 jwt-asymmetric RSA (JWT RS256) medium']],
  ['two separate lists are two findings', 'src/a.js', "const a = ['RS256'];\nconst b = ['RS512'];\n", ['1 jwt-asymmetric RSA (JWT RS256) medium', '2 jwt-asymmetric RSA (JWT RS512) medium']],
  ['a commented-out entry does not hide the live one', 'src/a.js', "const a = [\n  // 'RS256',\n  'RS512',\n];\n", ['3 jwt-asymmetric RSA (JWT RS512) medium']],
  ['algorithms option is reported once, at its own severity', 'src/a.js', "jwt.verify(t, k, { algorithms: [\n  'RS256',\n  'RS384',\n] });\n", ['1 jwt-asymmetric RSA (JWT RS256) high']],
  ['positional algorithm argument', 'app/a.py', "token = jwt.encode(claims, key, 'ES256')\n", ['1 jwt-asymmetric ECDSA P-256 (JWT ES256) medium']],
  ['repeated switch branches', 'src/a.js', "switch (a) {\n  case 'RS256':\n    x();\n    break;\n  case 'RS384':\n    y();\n    break;\n}\n", ['2 jwt-asymmetric RSA (JWT RS256) medium']],
  ['RS256 in prose, errors, comments and docstrings', 'src/a.js', "// use 'RS256'\n/* or 'ES256' */\nthrow new Error('only RS256 and ES256 are supported');\n", []],
  ['RS256 in a Python docstring', 'app/a.py', 'def f():\n    """\n    >>> get("RS256")\n    """\n', []],
  ['TypeScript union types and test titles', 'src/a.ts', "type Alg = 'RS256' | 'ES256';\nit('RS256', () => {});\n", []],
  ['HMAC names', 'src/a.js', "const ALGS = ['HS256', 'HS384', 'HS512'];\n", []],

  // SSH algorithm names
  ['SSH lists never go above medium', 'src/a.js', "conn.connect({ algorithms: { kex: ['ecdh-sha2-nistp256', 'diffie-hellman-group14-sha256'], serverHostKey: ['ssh-rsa', 'ssh-ed25519'] } });\n",
    ['1 ssh-algorithm-name RSA (SSH) medium', '1 ssh-algorithm-name Ed25519 (SSH) medium', '1 ssh-kex-name ECDH (SSH) medium', '1 ssh-kex-name DH (SSH) medium']],
  ['SSH kex list with a PQ hybrid', 'app/a.py', 'KEX = ("mlkem768x25519-sha256", "curve25519-sha256")\n', []],
  ['SSH algorithms that are switched off', 'app/a.py', 'c.connect(h, disabled_algorithms={"pubkeys": ["ssh-rsa"], "kex": ["diffie-hellman-group14-sha256"]})\n', []],
  ['ssh2 remove list', 'src/a.js', "const algorithms = { serverHostKey: { remove: ['ssh-rsa'] } };\n", []],
  ['SSH key line sniffing', 'app/a.py', 'ok = line.startswith(b"ssh-rsa")\n', []],

  // XML signatures, DH maths
  ['XML signature URI', 'src/a.js', "const s = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';\n", ['1 xmldsig-algorithm RSA (XML signature) medium']],
  ['other XML security URIs', 'src/a.js', "const s = 'http://www.w3.org/2001/04/xmlenc#sha256';\nconst n = 'http://www.w3.org/2000/09/xmldsig#';\n", []],
  ['textbook DH', 'app/a.py', 'pub = pow(self.g, self.x, self.p)\n', ['1 dh-keyexchange DH or ElGamal (modular exponentiation) high']],
  ['ordinary three-argument pow', 'app/a.py', 'a = pow(base, exp, mod)\nb = pow(g, 2, p)\nc = pow(g, x)\n', []],
  ['MODP prime', 'app/a.py', 'P = 0xFFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E08\n', ['1 dh-params DH (MODP group) high']],
  ['another long hex number', 'app/a.py', 'M = 0xFFFFFFFFFFFFFFFF0000000000000000FFFFFFFFFFFFFFFF\n', []],

  // Node and JS libraries
  ['promisified generateKeyPair', 'src/a.js', "const k = await promisify(generateKeyPair)('rsa', { modulusLength: 2048 });\n", ['1 rsa-keygen RSA-2048 high']],
  ['jose generateKeyPair', 'src/a.js', "const k = await generateKeyPair('PS256');\n", ['1 jwt-asymmetric RSA (JWT PS256) high']],
  ['plain generateKeyPair is not counted twice', 'src/a.js', "generateKeyPair('ec', { namedCurve: 'P-256' }, cb);\n", ['1 ecdsa-keygen ECDSA P-256 high']],
  ['PQ key generation', 'src/a.js', "const k = await promisify(generateKeyPair)('ml-dsa-65');\n", []],
  ['one-shot crypto.sign', 'src/a.js', "crypto.sign('sha256', data, key);\ncrypto.verify(null, data, key, sig);\n", ['1 rsa-sign RSA or ECDSA (key-dependent) high', '2 eddsa-sign Ed25519 or Ed448 high']],
  ['sign on some other crypto wrapper', 'src/a.js', 'const s = await crypto.sign(client.key, data);\n', []],
  ['createSign with a variable digest', 'src/a.js', 'crypto.createSign(digest).update(d);\n', ['1 rsa-sign RSA or ECDSA (key-dependent) high']],
  ['createSign defined by another library', 'src/a.js', 'jws.createSign({ header, payload });\nfunction createSign(opts) {}\n', []],
  ['signature digest name in a constant', 'src/a.js', "const DIGEST = 'RSA-SHA256';\nconst J = { alg: 'SHA256withECDSA' };\n", ['1 rsa-sign RSA medium', '2 ecdsa-sign ECDSA medium']],
  ['digest name in prose', 'src/a.js', "const help = 'We used RSA-SHA256 before';\n", []],
  ['crypto.diffieHellman', 'src/a.js', 'const z = crypto.diffieHellman({ privateKey, publicKey });\n', ['1 ecdh-keyexchange ECDH or DH (key-dependent) critical']],
  ['WebCrypto algorithm object in a config file', 'src/a.js', "export const ALG = { name: 'ECDSA', namedCurve: 'P-384' };\n", ['1 ecdsa-sign ECDSA P-384 high']],
  ['objects that only have the name', 'src/a.js', "const topic = { name: 'ECDSA', url: '/ecdsa' };\n", []],
  ['node-forge', 'src/a.js', "const forge = require('node-forge');\nconst k = forge.pki.privateKeyFromPem(pem);\nconst h = forge.md.md5.create();\nconst ok = forge.md.sha256.create();\n",
    ['2 rsa-key-load RSA high', '3 weak-hash MD5 medium']],
  ['pki and md helpers without node-forge', 'src/a.js', 'const k = pki.privateKeyFromPem(pem);\nconst h = md.md5.create();\n', []],
  ['elliptic through its lower-case class', 'src/a.js', "const { ec } = require('elliptic');\nconst c = new ec('secp256k1');\n", ['2 ecdsa-keygen ECDSA secp256k1 high']],
  ['a class called ec without elliptic', 'src/a.js', "const c = new ec('secp256k1');\n", []],
  ['jsrsasign key generation', 'src/a.js', "const kp = KEYUTIL.generateKeypair('RSA', 2048);\n", ['1 rsa-keygen RSA-2048 high']],
  ['jsrsasign key parsing', 'src/a.js', 'const k = KEYUTIL.getKey(pem);\n', []],
  ['libsodium', 'src/a.js', 'sodium.crypto_sign_detached(m, sk);\nsodium.crypto_box_seal(m, pk);\n', ['1 eddsa-sign Ed25519 high', '2 ecdh-keyexchange X25519 critical']],
  ['libsodium symmetric calls', 'src/a.js', 'sodium.crypto_secretbox_easy(m, n, k);\nsodium.crypto_generichash(32, m);\n', []],
  ['one-shot weak hashes', 'src/a.js', "await crypto.subtle.digest('SHA-1', d);\ncrypto.hash('md5', d);\n", ['1 weak-hash SHA-1 medium', '2 weak-hash MD5 medium']],
  ['one-shot strong hash', 'src/a.js', "await crypto.subtle.digest('SHA-256', d);\n", []],
  ['weak hash as an option or a default', 'src/a.js', "const a = opts.algorithm || 'sha1';\nhasha(f, { algorithm: 'md5' });\n", ['1 weak-hash SHA-1 medium', '2 weak-hash MD5 medium']],
  ['TOTP uses HMAC-SHA1', 'src/a.js', "const totp = new TOTP({ algorithm: 'SHA1' });\n", []],
  ['CryptoJS', 'src/a.js', "CryptoJS.MD5(x);\nCryptoJS.TripleDES.encrypt(m, k);\nconst md5 = require('md5');\n", ['1 weak-hash MD5 medium', '2 weak-cipher 3DES high', '3 weak-hash MD5 medium']],
  ['CryptoJS strong calls', 'src/a.js', 'CryptoJS.SHA256(x);\nCryptoJS.AES.encrypt(m, k);\n', []],
  ['cipher name in a constant', 'src/a.js', "const ALGO = 'des-ede3-cbc';\ncrypto.createCipheriv(ALGO, k, iv);\n", ['1 weak-cipher 3DES high']],
  ['cipher name only compared, or no cipher call', 'src/a.js', "if (name === 'des-ede3-cbc') reject();\ncrypto.createCipheriv(ALGO, k, iv);\n", []],

  // Python names resolved through imports
  ['cryptography functions imported by name', 'app/a.py', `${PYCA}.asymmetric.rsa import generate_private_key\nk = generate_private_key(public_exponent=65537, key_size=3072)\n`, ['2 rsa-keygen RSA-3072 high']],
  ['cryptography module alias', 'app/a.py', `${PYCA}.asymmetric import padding as asym_padding, ec as _ec\nk = _ec.generate_private_key(_ec.SECP256R1())\nc = pub.encrypt(m, asym_padding.OAEP(mgf=g))\n`,
    ['2 ecdsa-keygen ECDSA P-256 high', '3 rsa-encrypt RSA critical']],
  ['cryptography classes from a multi-line import', 'app/a.py', `${PYCA}.asymmetric.ec import (\n    ECDSA,\n    ECDH,  # agreement\n    SECP384R1,\n)\nsig = key.sign(m, ECDSA(h))\nz = key.exchange(ECDH(), peer)\n`,
    ['6 ecdsa-sign ECDSA high', '7 ecdh-keyexchange ECDH critical']],
  ['same names defined locally', 'app/a.py', 'class ECDSA:\n    pass\n\ndef generate_private_key(n):\n    return n\n\nECDSA()\ngenerate_private_key(key_size)\nmd5(x)\n', []],
  ['same names imported from another package', 'app/a.py', 'from cryptography.hazmat.primitives import serialization\nfrom ourlib.rsa import generate_private_key, PSS\ngenerate_private_key(1)\nPSS()\n', []],
  ['key number classes', 'app/a.py', `${PYCA}.asymmetric.rsa import RSAPublicNumbers\n${PYCA}.asymmetric import dh\nk = RSAPublicNumbers(e, n)\nd = dh.DHPublicNumbers(y, p)\n`, ['3 rsa-key-load RSA high', '4 dh-keyexchange DH critical']],
  ['curve in a default argument', 'app/a.py', `${PYCA}.asymmetric import ec\ndef gen(curve=ec.SECP256R1()):\n    pass\n`, ['2 ec-curve ECDSA P-256 high']],
  ['type checks and annotations', 'app/a.py', `${PYCA}.asymmetric.ec import EllipticCurvePublicKey, SECP256R1\n${PYCA}.asymmetric.rsa import RSAPublicKey\ndef f(k: RSAPublicKey) -> bool:\n    return isinstance(k.curve, SECP256R1)\n`, []],
  ['raw public key loading and X25519 exchange', 'app/a.py', `${PYCA}.asymmetric.x25519 import X25519PublicKey\npeer = X25519PublicKey.from_public_bytes(b)\n\n\nz = key.exchange(peer)\n`, ['2 ecdh-key-load X25519 critical', '5 ecdh-keyexchange X25519 critical']],
  ['an exchange method elsewhere', 'app/a.py', 'rate = bank.exchange(currency)\n', []],
  ['PyCryptodome through an alias', 'app/a.py', 'from Crypto.PublicKey import RSA as R\nfrom Crypto.Hash import MD5 as M\nk = R.import_key(pem)\nh = M.new(d)\n', ['3 rsa-key-load RSA high', '4 weak-hash MD5 medium']],
  ['PyCryptodome strong calls', 'app/a.py', 'from Crypto.Cipher import AES\nfrom Crypto.Hash import SHA256\nAES.new(k, AES.MODE_GCM)\nSHA256.new(d)\n', []],
  ['hashlib by name, called and as a value', 'app/a.py', 'from hashlib import md5, sha1\nh = md5(b)\nT = {"sha1": sha1}\n', ['2 weak-hash MD5 medium', '3 weak-hash SHA-1 medium']],
  ['hashlib alias and non-security use', 'app/a.py', 'import hashlib as hl\nh = hl.md5(b)\ni = hl.md5(b, usedforsecurity=False)\n', ['2 weak-hash MD5 medium', '3 weak-hash MD5 low']],
  ['hash names in messages, HMAC and keyword arguments', 'app/a.py', 'import hmac\nfrom hashlib import sha1, md5\nm = hmac.new(k, d, sha1)\nraise ValueError("md5 and sha1 are not supported")\nf(sha1=1)\n# sha1 was here\n', []],
  ['decrepit cipher as a value', 'app/a.py', 'from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES\nC = {"class": TripleDES}\n', ['2 weak-cipher 3DES high']],
  ['ssl constant by name', 'app/a.py', 'from ssl import PROTOCOL_TLSv1, PROTOCOL_TLS_CLIENT\nc = SSLContext(PROTOCOL_TLSv1)\n', ['2 tls-legacy-protocol TLSv1 high']],
  ['modern ssl constant', 'app/a.py', 'from ssl import PROTOCOL_TLS_CLIENT\nc = SSLContext(PROTOCOL_TLS_CLIENT)\n', []],
  ['PyNaCl', 'app/a.py', 'import nacl.signing\nfrom nacl.public import SealedBox\ns = nacl.signing.SigningKey.generate()\nb = SealedBox(pk)\n', ['3 eddsa-sign Ed25519 high', '4 ecdh-keyexchange X25519 critical']],
  ['PyNaCl secret box', 'app/a.py', 'from nacl.secret import SecretBox\nb = SecretBox(k)\n', []],
  ['python-ecdsa and python-rsa', 'app/a.py', 'import rsa\nfrom ecdsa import SigningKey\nk = SigningKey.generate()\nc = rsa.encrypt(m, pub)\n', ['3 ecdsa-sign ECDSA high', '4 rsa-encrypt RSA critical']],
  ['a local module attribute called rsa', 'app/a.py', 'from ourlib import SigningKey, rsa\nk = SigningKey.generate()\nrsa.encrypt(m)\n', []],
  ['pyOpenSSL key generation', 'app/a.py', 'from OpenSSL import crypto\nk = crypto.PKey()\nk.generate_key(crypto.TYPE_RSA, 2048)\nif k.type() == crypto.TYPE_RSA:\n    pass\n', ['3 rsa-keygen RSA-2048 high']],
  ['JWK generation and python-jose constants', 'app/a.py', 'k = jwk.JWK.generate(kty="RSA", size=2048)\na = ALGORITHMS.ES256\n', ['1 jwt-asymmetric RSA (JWK) high', '2 jwt-asymmetric ECDSA P-256 (JWT ES256) high']],
  ['symmetric JWK', 'app/a.py', 'k = jwk.JWK.generate(kty="oct", size=256)\na = ALGORITHMS.HS256\n', []],
  ['paramiko key use, not the class statement', 'app/a.py', 'import paramiko\nclass RSAKey(PKey):\n    pass\n\n\nk = RSAKey(filename=f)\n', ['6 paramiko-key RSA high']],

  // PEM header strings without a key
  ['PEM armor added and stripped in JS', 'src/a.js', "const pem = '-----BEGIN PRIVATE KEY-----\\n' +\n  Buffer.from(der).toString('base64').match(/.{1,64}/g).join('\\n') +\n  '\\n-----END PRIVATE KEY-----\\n';\nconst b = pem.replace(/-----BEGIN RSA PRIVATE KEY-----/, '').replace(/-----END RSA PRIVATE KEY-----/, '');\n", []],
  ['PEM template and placeholder', 'app/a.py', 'A = f"-----BEGIN PRIVATE KEY-----\\n{body}\\n-----END PRIVATE KEY-----"\nB = """-----BEGIN RSA PRIVATE KEY-----\n...\n-----END RSA PRIVATE KEY-----"""\n', []],
];

for (const [name, path, code, expected] of CASES) {
  test(`${expected.length ? 'found' : 'no findings'}: ${name}`, () => {
    assert.deepEqual(brief(scan(path, code)).sort(), [...expected].sort());
  });
}

const der = generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64');
const [BEGIN, END] = ['-----BEGIN PRIVATE KEY-----', '-----END PRIVATE KEY-----'];

test('a real key in source is still critical, whole or split over string pieces', () => {
  for (const code of [`const k = \`${BEGIN}\n${der}\n${END}\`;\n`, `const k = '${BEGIN}\\n${der.slice(0, 32)}' +\n  '${der.slice(32)}\\n${END}';\n`])
    assert.deepEqual(brief(scan('src/a.js', code)), ['1 pem-private-key Ed25519 critical']);
});

test('a real key after a lone header string is reported on its own line', () => {
  assert.deepEqual(brief(scan('src/a.js', `const HEAD = '${BEGIN}';\nconst x = 1;\nconst k = \`${BEGIN}\n${der}\n${END}\`;\n`)), ['3 pem-private-key Ed25519 critical']);
});

test('code between PEM header strings is still scanned', () => {
  const code = `const k = \`${BEGIN}\n${der}\n${END}\`;\nconst h = '${BEGIN}';\ncrypto.createECDH('prime256v1');\nconst f = '${END}';\n`;
  assert.deepEqual(brief(scan('src/a.js', code)), ['1 pem-private-key Ed25519 critical', '5 ecdh-keyexchange ECDH P-256 critical']);
});

test('hostile input stays fast', () => {
  const rep = (s) => s.repeat(Math.ceil(400000 / s.length));
  const inputs = [
    ['a.js', rep(`${BEGIN}\n`)], ['a.js', `x = [\n${rep("'RS256', 'ssh-rsa',\n")}`], ['a.js', `crypto.sign('RSA-SHA256'${rep('\n')}`],
    ['a.py', rep('from hashlib import md5\nx = md5(1)\n')], ['a.py', `import hashlib\n${rep('from x import (\n')}`], ['a.py', `from cryptography.hazmat import x\n${rep('a.a.a.a.a.a.a.a.\n')}`],
  ];
  const t = performance.now();
  for (const [path, content] of inputs) scan(path, content);
  assert.ok(performance.now() - t < 5000);
});
