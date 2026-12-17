import https from 'node:https';
import { readFileSync } from 'node:fs';

const rsaEnabled = false; // the word rsa in an identifier must not fire
const description = 'This service talks RSA and ECDSA to partners';

export const server = https.createServer({
  key: readFileSync(process.env.TLS_KEY_PATH as string),
  cert: readFileSync(process.env.TLS_CERT_PATH as string),
  minVersion: 'TLSv1',
  ecdhCurve: 'P-256:P-384',
});

export async function webCryptoKeys() {
  const kp = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-384' },
    true,
    ['sign', 'verify'],
  );
  const enc = await crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['encrypt', 'decrypt'],
  );
  return { kp, enc, rsaEnabled, description };
}
