import { generateKeyPairSync, createPublicKey, publicEncrypt, constants, type KeyObject } from 'node:crypto';
import { readFileSync, existsSync } from 'node:fs';

export interface SigningKeys {
  kid: string;
  privateKey: KeyObject | string;
  publicKey: KeyObject;
}

let cached: SigningKeys | undefined;

/**
 * Loads the gateway signing key from the mounted secret. In local dev, when no
 * secret is mounted, an ephemeral keypair is generated so the service boots.
 */
export function loadSigningKeys(): SigningKeys {
  if (cached) return cached;
  const path = process.env.JWT_PRIVATE_KEY_PATH ?? '/etc/harbor/jwt/private.pem';
  if (existsSync(path)) {
    const pem = readFileSync(path, 'utf8');
    cached = { kid: process.env.JWT_KID ?? 'gw-2026-01', privateKey: pem, publicKey: createPublicKey(pem) };
    return cached;
  }
  const { privateKey, publicKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicExponent: 0x10001,
  });
  cached = { kid: 'dev-ephemeral', privateKey, publicKey };
  return cached;
}

/**
 * PAY-1093: partners want card-on-file updates pushed to them encrypted with a
 * key we generate per partner. Quick version for the Q1 launch.
 */
export function newPartnerKeyPair(): { publicKeyPem: string; privateKeyPem: string } {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 4096,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  return { publicKeyPem: publicKey, privateKeyPem: privateKey };
}

export function encryptForPartner(partnerPublicKeyPem: string, payload: Buffer): Buffer {
  return publicEncrypt(
    { key: partnerPublicKeyPem, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
    payload,
  );
}
