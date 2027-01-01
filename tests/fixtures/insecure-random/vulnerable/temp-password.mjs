import express from 'express';
import bcrypt from 'bcryptjs';
import { users } from './db.mjs';
import { requireAdmin } from './auth.mjs';

const router = express.Router();
const CHARSET = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%';

const randomPassword = (n = 14) =>
  Array.from({ length: n }, () => CHARSET[Math.floor(Math.random() * CHARSET.length)]).join('');

router.post('/admin/accounts/:id/temporary-password', requireAdmin, async (req, res) => {
  const temporary = randomPassword();
  const hash = await bcrypt.hash(temporary, 12);
  await users.update(req.params.id, { passwordHash: hash, mustChangePassword: true });
  res.json({ temporaryPassword: temporary });
});

export default router;
