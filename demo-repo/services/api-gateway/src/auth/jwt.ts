import jwt, { type JwtPayload } from 'jsonwebtoken';
import type { NextFunction, Request, Response } from 'express';
import { loadSigningKeys } from './keys.js';

const ISSUER = 'https://auth.harbor-pay.example';
const AUDIENCE = 'harbor-pay-api';

export function issueServiceToken(subject: string, scopes: string[]): string {
  const { privateKey, kid } = loadSigningKeys();
  return jwt.sign({ scope: scopes.join(' ') }, privateKey, {
    algorithm: 'RS256',
    keyid: kid,
    issuer: ISSUER,
    audience: AUDIENCE,
    subject,
    expiresIn: '10m',
  });
}

export function requireAuth(req: Request, res: Response, next: NextFunction): void {
  const header = req.header('authorization') ?? '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  if (!token) {
    res.status(401).json({ error: 'missing_token' });
    return;
  }
  try {
    const { publicKey } = loadSigningKeys();
    const claims = jwt.verify(token, publicKey, {
      algorithms: ['RS256'],
      issuer: ISSUER,
      audience: AUDIENCE,
    }) as JwtPayload;
    res.locals.subject = claims.sub;
    res.locals.scopes = String(claims.scope ?? '').split(' ');
    next();
  } catch {
    res.status(401).json({ error: 'invalid_token' });
  }
}
