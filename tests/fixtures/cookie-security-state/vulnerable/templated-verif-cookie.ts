import type { Request, Response } from 'express';
import { Router } from 'express';
import { users } from '../services/users';

export const emailChange = Router();

emailChange.post('/account/email/confirm', async (req: Request, res: Response) => {
  const flow = String(req.query.flow ?? 'email');
  const pending = req.cookies[`verif_${flow}`];
  if (!pending) return res.status(400).json({ error: 'nothing to confirm' });

  const { userId, email, verified } = JSON.parse(pending);
  if (verified !== true) return res.status(403).json({ error: 'not verified' });

  await users.update(userId, { email });
  res.clearCookie(`verif_${flow}`);
  return res.json({ ok: true });
});
