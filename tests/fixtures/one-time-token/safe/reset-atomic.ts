
import { NextRequest, NextResponse } from 'next/server';
import { createHash } from 'crypto';
import bcrypt from 'bcryptjs';
import { prisma } from '@/lib/prisma';

export async function POST(request: NextRequest) {
  const { token, password } = await request.json();
  if (typeof token !== 'string' || typeof password !== 'string' || password.length < 12) {
    return NextResponse.json({ error: 'Invalid request' }, { status: 400 });
  }

  const tokenHash = createHash('sha256').update(token).digest('hex');
  const now = new Date();
  const consumed = await prisma.passwordResetToken.updateMany({
    where: { tokenHash, usedAt: null, expiresAt: { gt: now } },
    data: { usedAt: now },
  });
  if (consumed.count !== 1) {
    return NextResponse.json({ error: 'Invalid or expired link' }, { status: 400 });
  }
  const { userId } = await prisma.passwordResetToken.findUniqueOrThrow({ where: { tokenHash } });

  const passwordHash = await bcrypt.hash(password, 12);
  await prisma.$transaction([
    prisma.user.update({ where: { id: userId }, data: { passwordHash } }),
    prisma.session.deleteMany({ where: { userId } }),
  ]);
  return NextResponse.json({ ok: true });
}
