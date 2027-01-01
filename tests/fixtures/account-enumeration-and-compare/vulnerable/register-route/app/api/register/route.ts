import { NextResponse } from 'next/server';
import { hash } from 'bcryptjs';
import { prisma } from '@/lib/prisma';

export async function POST(request: Request) {
  const { email, password, name } = await request.json();
  if (typeof email !== 'string' || typeof password !== 'string' || password.length < 12) {
    return NextResponse.json({ error: 'Invalid input' }, { status: 400 });
  }
  const existing = await prisma.user.findUnique({ where: { email: email.toLowerCase() } });
  if (existing) {
    return NextResponse.json({ error: 'This email is already registered' }, { status: 409 });
  }
  const passwordHash = await hash(password, 12);
  await prisma.user.create({ data: { email: email.toLowerCase(), name, passwordHash } });
  return NextResponse.json({ ok: true }, { status: 201 });
}
