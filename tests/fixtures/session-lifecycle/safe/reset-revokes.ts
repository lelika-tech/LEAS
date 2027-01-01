
import type { NextApiRequest, NextApiResponse } from 'next';
import { createHash } from 'crypto';
import bcrypt from 'bcryptjs';
import { prisma } from '@/lib/prisma';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== 'POST') return res.status(405).end();
  const { token, password } = req.body ?? {};
  if (typeof token !== 'string' || typeof password !== 'string' || password.length < 12) {
    return res.status(400).json({ error: 'Invalid request' });
  }

  const tokenHash = createHash('sha256').update(token).digest('hex');
  const now = new Date();
  const consumed = await prisma.passwordResetToken.updateMany({
    where: { tokenHash, usedAt: null, expiresAt: { gt: now } },
    data: { usedAt: now },
  });
  if (consumed.count !== 1) return res.status(400).json({ error: 'Invalid or expired link' });

  const { userId } = await prisma.passwordResetToken.findUniqueOrThrow({ where: { tokenHash } });
  await prisma.$transaction([
    prisma.user.update({
      where: { id: userId },
      data: { passwordHash: await bcrypt.hash(password, 12), tokenVersion: { increment: 1 } },
    }),
    prisma.session.deleteMany({ where: { userId } }),
    prisma.refreshToken.deleteMany({ where: { userId } }),
  ]);
  return res.status(200).json({ ok: true });
}
