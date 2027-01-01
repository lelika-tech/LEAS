import { cookies } from 'next/headers';
import { NextResponse } from 'next/server';

function makeToken(): string {
  return Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2);
}

export async function GET() {
  const csrfToken = makeToken();
  const jar = await cookies();
  jar.set('csrf', csrfToken, { httpOnly: true, sameSite: 'strict', secure: true });
  return NextResponse.json({ csrfToken });
}
