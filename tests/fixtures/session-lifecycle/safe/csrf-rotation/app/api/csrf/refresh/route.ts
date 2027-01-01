import { NextResponse } from 'next/server';
import { cookies } from 'next/headers';
import { generateCsrfToken, hashCsrfToken } from '../../../../lib/csrf';
import { db } from '@/lib/db';

export async function POST() {
  const jar = await cookies();
  const sessionId = jar.get('sid')?.value;
  if (!sessionId) return NextResponse.json({ error: 'no session' }, { status: 401 });

  const token = generateCsrfToken();
  await db.csrfSecret.update({ where: { sessionId }, data: { hash: hashCsrfToken(token), rotatedAt: new Date() } });
  jar.set('csrf', token, { httpOnly: false, sameSite: 'strict', secure: true, path: '/' });
  return NextResponse.json({ csrfToken: token });
}
