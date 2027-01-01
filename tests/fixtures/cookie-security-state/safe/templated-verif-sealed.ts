import type { Request, Response } from 'express';
import { Router } from 'express';
import { createHmac, timingSafeEqual } from 'node:crypto';
import { users } from '../services/users';

export const emailChange = Router();

const SECRET = process.env.COOKIE_SECRET as string;

function openPayload(raw: string): { userId: string; email: string; verified: boolean } | null {
  const [body, mac] = raw.split('.');
  const expected = createHmac('sha256', SECRET).update(body).digest('base64url');
  if (!mac || expected.length !== mac.length || !timingSafeEqual(Buffer.from(expected), Buffer.from(mac))) return null;
  return JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
}

emailChange.post('/account/email/confirm', async (req: Request, res: Response) => {
  const flow = String(req.query.flow ?? 'email');
  const pending = req.cookies[`verif_${flow}`];
  if (!pending) return res.status(400).json({ error: 'nothing to confirm' });

  const payload = openPayload(pending);
  if (!payload || payload.verified !== true) return res.status(403).json({ error: 'not verified' });

  await users.update(payload.userId, { email: payload.email });
  res.clearCookie(`verif_${flow}`);
  return res.json({ ok: true });
});
