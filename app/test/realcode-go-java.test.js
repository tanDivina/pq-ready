// Rules added after the Dec 2026 run on third-party Go, Java, Ruby, PHP and config code.
// Snippets are written for this file from public API docs. Each rule has a hit and a near miss.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanFiles, detectLanguage } from '../src/scanner/index.js';

const scan = (path, content) => scanFiles([{ path, content }]).findings.map((f) => `${f.line} ${f.ruleId} ${f.algorithm}`);

/** [name, path, code, expected findings] */
const CASES = [
  // ----- Go -----
  ['3DES', 'a.go', 'c, _ := des.NewTripleDESCipher(k)', ['1 weak-cipher 3DES']],
  ['DES', 'a.go', 'c, _ := des.NewCipher(k)', ['1 weak-cipher DES']],
  ['RC4', 'a.go', 'c, _ := rc4.NewCipher(k)', ['1 weak-cipher RC4']],
  ['import, plain, alias and block', 'a.go', 'import "crypto/rsa"\nimport (\n\t"fmt"\n\tec "crypto/ecdsa" // keys\n)', ['1 go-crypto-import RSA', '4 go-crypto-import ECDSA']],
  ['import path in a table or call is a name', 'a.go', 'var t = map[string]int{\n\t"crypto/rsa": 1,\n}\nvar l = []string{\n\t"crypto/ecdh",\n}\nfunc f() string {\n\tp := P{"crypto/dsa", "x"}\n\treturn "crypto/ecdsa"\n}', []],
  ['RSA key size in an expression', 'a.go', 'k, _ := rsa.GenerateKey(rand.Reader, *bits)\nk, _ = rsa.GenerateKey(rand.Reader, cfg.Size())\nk, _ = rsa.GenerateKey(rand.Reader, 3072)', ['1 rsa-keygen RSA', '2 rsa-keygen RSA', '3 rsa-keygen RSA-3072']],
  ['RSA session key and options types', 'a.go', 'rsa.DecryptPKCS1v15SessionKey(nil, k, c, s)\nd.Decrypt(nil, c, &rsa.OAEPOptions{Hash: h})\nd.Sign(r, sum, &rsa.PSSOptions{Hash: h})', ['1 rsa-encrypt RSA', '2 rsa-encrypt RSA', '3 rsa-sign RSA']],
  ['RSA type switch is not a use', 'a.go', 'switch o := opts.(type) {\ncase *rsa.OAEPOptions:\ncase *rsa.PSSOptions:\n}', []],
  ['ECDSA with a curve variable', 'a.go', 'k, _ := ecdsa.GenerateKey(curve, rand.Reader)', ['1 ecdsa-keygen ECDSA']],
  ['Ed25519 verify', 'a.go', 'ok := ed25519.Verify(pub, msg, sig)\nvar k ed25519.PublicKey', ['1 eddsa-sign Ed25519']],
  ['ECDH method needs a peer key', 'a.go', 'import "crypto/ecdh"\ns, _ := priv.ECDH(peer)\nk, _ := ecdsaKey.ECDH()', ['2 ecdh-keyexchange ECDH']],
  ['NaCl box', 'a.go', 'import "golang.org/x/crypto/nacl/box"\nout := box.Seal(n[:], m, &n, pub, priv)', ['2 ecdh-keyexchange X25519']],
  ['box from another package', 'a.go', 'import "example.com/ui/box"\nbox.Open(w)', []],
  ['single-algorithm key parsers', 'a.go', 'x509.ParsePKCS1PrivateKey(der)\nx509.ParseECPrivateKey(der)', ['1 x509-key-parse RSA', '2 x509-key-parse ECDSA']],
  ['PKCS8 can hold any key type', 'a.go', 'x509.ParsePKCS8PrivateKey(der)', []],
  ['certificate template algorithm', 'a.go', 't := x509.Certificate{SignatureAlgorithm: x509.SHA1WithRSA}\nt.SignatureAlgorithm = x509.ECDSAWithSHA256', ['1 rsa-sign RSA (SHA1WithRSA)', '1 weak-hash SHA-1', '2 ecdsa-sign ECDSA (ECDSAWithSHA256)']],
  ['certificate algorithm comparison', 'a.go', 'if c.SignatureAlgorithm == x509.SHA256WithRSA {', []],
  ['hash passed as a value', 'a.go', 'import "crypto/md5"\nm := hmac.New(md5.New, key)', ['2 weak-hash MD5']],
  ['crypto.SHA1 as signature argument', 'a.go', 'verify.VerifyDigest(pub, crypto.SHA1, d, s)\nh := crypto.MD5.New()', ['1 weak-hash SHA-1', '2 weak-hash MD5']],
  ['crypto.SHA1 in tables and cases', 'a.go', 'var names = map[crypto.Hash]string{\n\tcrypto.SHA1: "sha1",\n}\nvar row = T{"x", crypto.MD5, false}\nswitch h {\ncase crypto.SHA1, crypto.SHA256:\n}', []],
  ['TLS fields set by assignment', 'a.go', 'cfg.MinVersion = tls.VersionTLS10\ncfg.CurvePreferences = []tls.CurveID{tls.X25519}', ['1 tls-legacy-protocol TLSv1', '2 tls-classical-kex ECDH (X25519)']],
  ['TLS version comparison', 'a.go', 'if cfg.MinVersion == tls.VersionTLS10 {', []],
  ['static RSA suites in use', 'a.go', 'c := &tls.Config{InsecureSkipVerify: true, CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA}}\ncipherNames := []string{"TLS_RSA_WITH_AES_256_CBC_SHA"}', ['1 tls-static-rsa-kex RSA key transport', '2 tls-static-rsa-kex RSA key transport']],
  ['static RSA suite tables, definitions and deny lists', 'a.go', 'const TLS_RSA_WITH_AES_128_CBC_SHA uint16 = 0x002f\nvar ids = map[string]uint16{\n\t"TLS_RSA_WITH_AES_128_CBC_SHA": tls.TLS_RSA_WITH_AES_128_CBC_SHA,\n}\nvar syms = []S{\n\t{"TLS_RSA_WITH_AES_128_CBC_SHA", Const, 1},\n}\nvar disabledCipherSuites = []uint16{\n\ttls.TLS_RSA_WITH_AES_128_CBC_SHA,\n}\nswitch id {\ncase tls.TLS_RSA_WITH_AES_128_CBC_SHA:\n}', []],
  ['go-jose algorithms', 'a.go', 'import "github.com/go-jose/go-jose/v4"\nk := jose.SigningKey{Algorithm: jose.ES256, Key: p}\nr := jose.Recipient{Algorithm: jose.RSA_OAEP_256, Key: p}\nswitch a {\ncase jose.RS256:\n}', ['2 jwt-asymmetric ECDSA P-256 (JWT ES256)', '3 rsa-encrypt RSA (JWE)']],

  // ----- Java and Kotlin -----
  ['constant passed to getInstance', 'A.java', 'private static final String ALG = "RSA";\nKeyPairGenerator.getInstance(ALG);\nMessageDigest.getInstance(DIGEST);\nprivate static final String DIGEST = "MD5";', ['2 rsa-keygen RSA', '3 weak-hash MD5']],
  ['constant with a safe value, and an unknown variable', 'A.java', 'private static final String D = "SHA-256";\nMessageDigest.getInstance(D);\nMessageDigest.getInstance(name);\nString other = "MD5";\nMessageDigest.getInstance(other);', []],
  ['constant already reported at its declaration', 'A.java', 'static final String S = "SHA256withRSA";\nSignature.getInstance(S);', ['1 rsa-sign RSA (SHA256withRSA)']],
  ['Kotlin val', 'A.kt', 'private const val T = "DESede/CBC/PKCS5Padding"\nval c = Cipher.getInstance(T)', ['2 weak-cipher 3DES']],
  ['algorithm names that are only compared', 'A.java', 'static final String X = "x";\nif (a.equals("SHA256withRSA")) {}\nswitch (a) { \n case "SHA1withDSA": break; }\nif ("SHA256withECDSA".equals(a)) {}', []],
  ['password-based and secret key algorithms', 'A.java', 'SecretKeyFactory.getInstance("PBEWithMD5AndDES");\nKeyGenerator.getInstance("DESede");\nSecretKeyFactory.getInstance("PBE");', ['1 weak-cipher DES with MD5 (PBE)', '2 weak-cipher 3DES', '3 weak-cipher DES with MD5 (PBE)']],
  ['strong secret key algorithms', 'A.java', 'SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");\nSecretKeyFactory.getInstance("PBEWithHmacSHA256AndAES_256");\nKeyGenerator.getInstance("AES");', []],
  ['weak hashes in helper libraries', 'A.java', 'Mac.getInstance("HmacMD5");\nHashing.sha1().hashBytes(b);\nDigestUtils.md5DigestAsHex(b);', ['1 weak-hash MD5', '2 weak-hash SHA-1', '3 weak-hash MD5']],
  ['strong hashes in helper libraries', 'A.java', 'Mac.getInstance("HmacSHA256");\nHashing.sha256().hashBytes(b);\nDigestUtils.sha256Hex(b);', []],
  ['OkHttp TLS version', 'A.java', 'b.tlsVersions(TlsVersion.TLS_1_0);\nc.tlsVersions(TlsVersion.TLS_1_2);\np.setProtocols(new String[] {"TLSv1.1", "TLSv1.2"});', ['1 tls-legacy-protocol TLSv1', '3 tls-legacy-protocol TLSv1.1']],
  ['JSSE suite lists', 'A.java', 's.setEnabledCipherSuites(new String[] {\n  "TLS_RSA_WITH_AES_128_CBC_SHA",\n  "SSL_RSA_WITH_RC4_128_SHA"\n});', ['2 tls-static-rsa-kex RSA key transport', '3 tls-static-rsa-kex RSA key transport']],
  ['JSSE exclusion and enum definition', 'A.java', 'ctx.setExcludeCipherSuites("TLS_RSA_WITH_AES_128_CBC_SHA");\nA(0x0005, "SSL_RSA_WITH_RC4_128_SHA"),\nTLS_RSA_WITH_AES_256_CBC_SHA(0x0035),', []],
  ['JWT libraries', 'A.java', 'b.signWith(k, Jwts.SIG.ES256);\nnew JWEHeader(JWEAlgorithm.ECDH_ES_A256KW, e);\nj.setAlgorithmHeaderValue(AlgorithmIdentifiers.RSA_USING_SHA256);\nb.signWith(k, Jwts.SIG.HS256);', ['1 jwt-asymmetric ECDSA P-256 (JWT ES256)', '2 ecdh-keyexchange ECDH (JWE)', '3 jwt-asymmetric RSA (JWT)']],
  ['BouncyCastle lightweight API', 'A.java', 'import org.bouncycastle.crypto.*;\ns = new ECDSASigner();\na = new X25519Agreement();\nd = new SHA256Digest();', ['2 ecdsa-sign ECDSA', '3 ecdh-keyexchange X25519']],
  ['same class names without BouncyCastle', 'A.java', 's = new RSAEngine();', []],
  ['BouncyCastle key generator names', 'A.java', 'KeyPairGenerator.getInstance("ECDSA", "BC");', ['1 ecdsa-keygen ECDSA']],

  // ----- Ruby -----
  ['PKey without the OpenSSL prefix', 'a.rb', 'include OpenSSL\nk = PKey::RSA.new(2048)\nk.is_a?(PKey::RSA)', ['2 rsa-keygen RSA-2048']],
  ['PKey.generate_key and Ed25519 gem', 'a.rb', "OpenSSL::PKey.generate_key('X25519')\nEd25519::SigningKey.generate", ['1 ecdh-keygen X25519', '2 eddsa-keygen Ed25519']],
  ['PKey methods', 'a.rb', "require 'openssl'\nkey.public_encrypt(d)\nkey.dsa_sign_asn1(h)", ['2 rsa-encrypt RSA', '3 ecdsa-sign ECDSA']],
  ['same method names without OpenSSL', 'a.rb', 'vault.public_encrypt(d)', []],
  ['cipher without parentheses', 'a.rb', "OpenSSL::Cipher.new 'des-ede3-cbc'\nOpenSSL::Cipher.new 'aes-256-gcm'", ['1 weak-cipher 3DES']],
  ['HMAC digest name', 'a.rb', "OpenSSL::HMAC.hexdigest('SHA1', k, d)\nOpenSSL::HMAC.hexdigest('SHA256', k, d)", ['1 weak-hash SHA-1']],
  ['cipher lists', 'a.rb', "ctx.ciphers = %w(TLS_RSA_WITH_AES_128_CBC_SHA)\nctx.ciphers = ['AES128-SHA', 'ECDHE-RSA-AES256-GCM-SHA384']\nctx.ciphers = 'HIGH:!aNULL:!MD5'\nctx.ciphers = @ciphers", ['1 tls-static-rsa-kex RSA key transport', '2 tls-static-rsa-kex RSA key transport']],
  ['protocol versions', 'a.rb', 'ctx.ssl_version = :TLSv1\nctx.min_version = OpenSSL::SSL::TLS1_1_VERSION\nctx.ssl_version = :TLSv1_2\nctx.min_version = :TLS1_2', ['1 tls-legacy-protocol TLSv1', '2 tls-legacy-protocol TLSv1.1']],

  // ----- PHP -----
  ['openssl_verify digest', 'a.php', '<?php\nopenssl_verify($d, $s, $k, OPENSSL_ALGO_SHA1);\nopenssl_verify($d, $s, $k, OPENSSL_ALGO_SHA256);', ['2 rsa-sign RSA or ECDSA (key-dependent)', '2 weak-hash SHA-1', '3 rsa-sign RSA or ECDSA (key-dependent)']],
  ['digest constant in a switch', 'a.php', '<?php\nswitch ($a) {\n case OPENSSL_ALGO_SHA1:\n}', []],
  ['hash family functions', 'a.php', "<?php\nhash_hmac('sha1', $d, $k);\nmd5_file($p);\nhash_hmac('sha256', $d, $k);\nfunction md5($x) {}", ['2 weak-hash SHA-1', '3 weak-hash MD5']],
  ['sodium', 'a.php', '<?php\nsodium_crypto_sign_detached($m, $k);\nsodium_crypto_box_seal($m, $p);\nsodium_crypto_secretbox($m, $n, $k);\nsodium_crypto_generichash($m);', ['2 eddsa-sign Ed25519', '3 ecdh-keyexchange X25519']],
  ['legacy openssl key functions', 'a.php', '<?php\nopenssl_private_encrypt($d, $o, $k);\nopenssl_dh_compute_key($p, $k);\nopenssl_pkey_get_private($p);', ['2 rsa-sign RSA', '3 ecdh-keyexchange DH']],
  ['phpseclib', 'a.php', "<?php\nuse phpseclib3\\Crypt\\EC;\n$k = EC::createKey('ed25519');\n$k = RSA::load($pem);", ['3 eddsa-keygen Ed25519', '4 rsa-keygen RSA']],
  ['Firebase JWT key', 'a.php', "<?php\nuse Firebase\\JWT\\Key;\n$k = new Key($pem, 'RS256');\n$h = new Key($s, 'HS256');", ['3 jwt-asymmetric RSA (JWT RS256)']],
  ['curl TLS version', 'a.php', '<?php\ncurl_setopt($c, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_0);\ncurl_setopt($c, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);', ['2 tls-legacy-protocol TLSv1']],

  // ----- Config -----
  ['shipped default config', 'openssl.cnf.dist', '[ req ]\ndefault_bits = 2048', ['2 rsa-keygen RSA-2048']],
  ['Apache proxy protocol', 'x.conf', 'SSLProxyProtocol all -SSLv3', ['1 tls-legacy-protocol TLSv1, TLSv1.1']],
  ['Apache proxy protocol, modern', 'x.conf', 'SSLProxyProtocol -all +TLSv1.2 +TLSv1.3', []],
  ['minimum version settings', 'a.yaml', 'tls-min-version: VersionTLS10\nminVersion: VersionTLS11\n---\ntls-min-version: VersionTLS12\nminVersion: "1.0"', ['1 tls-legacy-protocol TLSv1', '2 tls-legacy-protocol TLSv1.1']],
  ['PostgreSQL minimum version', 'postgresql.conf', "ssl_min_protocol_version = 'TLSv1.1'\n#next\nssl_min_protocol_version = 'TLSv1.2'", ['1 tls-legacy-protocol TLSv1.1']],
  ['ACM and Cloud KMS key types', 'a.tf', 'key_algorithm = "EC_prime256v1"\nalgorithm = "RSA_DECRYPT_OAEP_3072_SHA256"\nalgorithm = "EC_SIGN_P384_SHA384"\nalgorithm = "GOOGLE_SYMMETRIC_ENCRYPTION"', ['1 cloud-key-algorithm ECDSA P-256', '2 kms-classical-key RSA-3072', '3 kms-classical-key ECDSA P-384']],
];

for (const [name, path, code, want] of CASES) {
  test(`${path}: ${name}`, () => assert.deepEqual(scan(path, code), want));
}

test('template suffixes keep the language of the inner name', () => {
  assert.equal(detectLanguage('etc/nginx.conf.j2'), 'config');
  assert.equal(detectLanguage('config.php.dist'), 'php');
  assert.equal(detectLanguage('notes.example'), 'text');
  assert.equal(detectLanguage('view.html.erb'), 'text');
});

// Shapes that make a badly bounded regex backtrack: long runs with no closing token.
test('rules stay fast on adversarial input', () => {
  const n = 20000;
  const inputs = [
    ['a.go', `"crypto/rsa" x509 jose go-jose\n${'x.Sign('.repeat(n)}\nrsa.PSSOptions rsa.OAEPOptions crypto.SHA1\n${'x.Decrypt('.repeat(n)}`],
    ['b.go', `CipherSuites: []uint16{${'tls.TLS_RSA_WITH_A,'.repeat(n / 10)}`],
    ['c.go', `"crypto/rsa"\n${' '.repeat(n)}\n${'a '.repeat(n)}\nrsa.GenerateKey(${'a'.repeat(n)}`],
    ['A.java', `static final String A = "RSA";\n${'KeyPairGenerator.getInstance(B);'.repeat(n / 10)}\nsetProtocols(${'"a",'.repeat(n)}`],
    ['a.rb', `${'ciphers = %w('.repeat(n)}\n${'ciphers = ['.repeat(n)}`],
    ['a.php', `Firebase\\JWT ${'new Key('.repeat(n)}`],
  ];
  for (const [path, long] of inputs) {
    const content = long + '\n'.repeat(long.length / 500); // below the average line length that skips minified files
    const t = performance.now();
    const r = scanFiles([{ path, content }]);
    const ms = performance.now() - t;
    assert.equal(r.scannedFiles, 1, path);
    assert.ok(ms < 1500, `${path} took ${ms.toFixed(0)} ms`);
  }
});
