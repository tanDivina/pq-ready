import { generateKeyPairSync, createPublicKey, type KeyObject } from 'node:crypto';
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
