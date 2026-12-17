import { randomUUID } from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';

// Correlation ids only. Not a security control.
export function requestId(req: Request, res: Response, next: NextFunction): void {
  const incoming = req.header('x-request-id');
  res.locals.requestId = incoming && incoming.length <= 64 ? incoming : randomUUID();
  res.setHeader('x-request-id', res.locals.requestId);
  next();
}
