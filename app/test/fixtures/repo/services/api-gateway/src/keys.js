import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';

// Session key agreement with mobile clients
export function newSessionKeys() {
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.generateKeys();
  return ecdh;
}

export function signingKeys() {
  return crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
}

export function wrapForPartner(pubKey, secret) {
  return crypto.publicEncrypt({ key: pubKey, oaepHash: 'sha256' }, secret);
}

export function issueToken(user, privateKey) {
  return jwt.sign({ sub: user.id }, privateKey, { algorithm: 'RS256', expiresIn: '1h' });
}

export function etag(body) {
  return crypto.createHash('sha1').update(body).digest('hex');
}

export function legacyEncrypt(key, iv, data) {
  const c = crypto.createCipheriv('des-ede3-cbc', key, iv);
  return Buffer.concat([c.update(data), c.final()]);
}
