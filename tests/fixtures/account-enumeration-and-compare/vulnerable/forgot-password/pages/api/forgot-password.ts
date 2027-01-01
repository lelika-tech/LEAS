import type { NextApiRequest, NextApiResponse } from 'next';
import { randomBytes, createHash } from 'node:crypto';
import { db } from '../../lib/db';
import { sendResetEmail } from '../../lib/mail';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== 'POST') return res.status(405).end();
  const email = String(req.body?.email ?? '').toLowerCase();
  const user = await db.users.findByEmail(email);
  if (!user) {
    return res.status(400).json({ message: 'We could not find an account for that email.' });
  }
  const token = randomBytes(32).toString('hex');
  await db.resetTokens.insert({
    userId: user.id,
    tokenHash: createHash('sha256').update(token).digest('hex'),
    expiresAt: new Date(Date.now() + 30 * 60 * 1000),
  });
  await sendResetEmail(user.email, token);
  return res.json({ message: 'Reset link sent.' });
}
