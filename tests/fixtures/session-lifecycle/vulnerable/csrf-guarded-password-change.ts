import type { Request, Response } from 'express';
import bcrypt from 'bcryptjs';
import { verifyCsrf, rotateCsrf } from '../security/csrf';
import { db } from '../db';

export async function updatePassword(req: Request, res: Response) {
  if (!verifyCsrf(req.session.csrfSecret, req.get('x-csrf-token'))) {
    return res.status(403).json({ error: 'bad csrf token' });
  }
  const { current, next } = req.body;
  const user = await db.users.findById(req.session.userId);
  if (!user || !(await bcrypt.compare(current, user.passwordHash))) {
    return res.status(400).json({ error: 'wrong password' });
  }
  await db.users.update(user.id, { passwordHash: await bcrypt.hash(next, 12) });
  rotateCsrf(req.session);
  return res.json({ ok: true });
}
