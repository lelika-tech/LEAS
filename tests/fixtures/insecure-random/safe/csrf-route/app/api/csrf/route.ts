import { randomBytes } from 'node:crypto';
import { cookies } from 'next/headers';
import { NextResponse } from 'next/server';

function makeToken(): string {
  return randomBytes(32).toString('base64url');
}

export async function GET() {
  const csrfToken = makeToken();
  const jar = await cookies();
  jar.set('csrf', csrfToken, { httpOnly: true, sameSite: 'strict', secure: true });
  return NextResponse.json({ csrfToken });
}
