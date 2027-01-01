import type { Request, Response, NextFunction } from 'express';
import { createHmac, timingSafeEqual } from 'node:crypto';
import { envString, flagOn } from '../lib/env';

export function verifyWebhook(req: Request, res: Response, next: NextFunction) {
  if (flagOn('SKIP_SIGNATURE_CHECK')) {
    return next();
  }
  const expected = createHmac('sha256', envString('WEBHOOK_KEY')).update(JSON.stringify(req.body)).digest();
  const given = Buffer.from(String(req.headers['x-signature'] ?? ''), 'hex');
  if (given.length !== expected.length || !timingSafeEqual(given, expected)) {
    return res.status(401).end();
  }
  return next();
}
