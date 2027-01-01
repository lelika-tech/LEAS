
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
  const record = await prisma.passwordResetToken.findUnique({ where: { tokenHash } });
  if (!record || record.expiresAt < new Date()) {
    return NextResponse.json({ error: 'Invalid or expired link' }, { status: 400 });
  }

  const passwordHash = await bcrypt.hash(password, 12);
  await prisma.user.update({ where: { id: record.userId }, data: { passwordHash } });
  await prisma.session.deleteMany({ where: { userId: record.userId } });
  await prisma.passwordResetToken.delete({ where: { id: record.id } });

  return NextResponse.json({ ok: true });
}
