import { NextResponse } from 'next/server';
import { hash } from 'bcryptjs';
import { prisma } from '@/lib/prisma';
import { sendAccountExistsNotice, sendConfirmation } from '@/lib/mail';

const ACCEPTED = { message: 'Check your inbox to finish creating your account.' };

export async function POST(request: Request) {
  const { email, password, name } = await request.json();
  if (typeof email !== 'string' || typeof password !== 'string' || password.length < 12) {
    return NextResponse.json({ error: 'Invalid input' }, { status: 400 });
  }
  const normalized = email.toLowerCase();
  const existing = await prisma.user.findUnique({ where: { email: normalized } });
  if (existing) {
    await sendAccountExistsNotice(normalized);
    return NextResponse.json(ACCEPTED, { status: 202 });
  }
  const passwordHash = await hash(password, 12);
  const user = await prisma.user.create({ data: { email: normalized, name, passwordHash } });
  await sendConfirmation(user.id, normalized);
  return NextResponse.json(ACCEPTED, { status: 202 });
}
