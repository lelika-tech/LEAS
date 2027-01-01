import { NextResponse } from 'next/server';
import { randomBytes, createHash } from 'node:crypto';
import { prisma } from '@/lib/prisma';
import { sendMail } from '@/lib/mail';
import { logger } from '@/lib/logger';

export async function POST(request: Request) {
  const { email } = await request.json();
  const user = await prisma.user.findUnique({ where: { email: String(email) } });
  if (!user) return NextResponse.json({ ok: true });

  const resetToken = randomBytes(32).toString('hex');
  await prisma.passwordReset.create({
    data: {
      userId: user.id,
      tokenHash: createHash('sha256').update(resetToken).digest('hex'),
      expiresAt: new Date(Date.now() + 30 * 60 * 1000),
    },
  });

  logger.info(`password reset issued for ${user.id} (token ${resetToken.slice(0, 12)}...)`);

  await sendMail(user.email, `https://app.example.com/reset?token=${resetToken}`);
  return NextResponse.json({ ok: true });
}
