
import { NextRequest, NextResponse } from 'next/server';
import { verifyCredentials, createSession } from '@/lib/auth';

const MAX_ATTEMPTS = 5;
const WINDOW_MS = 15 * 60 * 1000;

export async function POST(request: NextRequest) {
  const now = Date.now();
  const count = Number(request.cookies.get('login_attempts')?.value ?? '0');
  const resetAt = Number(request.cookies.get('login_reset_at')?.value ?? '0');
  const attempts = now > resetAt ? 0 : count;

  if (attempts >= MAX_ATTEMPTS) {
    return NextResponse.json({ error: 'Too many attempts, try again later' }, { status: 429 });
  }

  const { email, password } = await request.json();
  const user = await verifyCredentials(String(email), String(password));
  if (!user) {
    const response = NextResponse.json({ error: 'Invalid email or password' }, { status: 401 });
    response.cookies.set('login_attempts', String(attempts + 1), { httpOnly: true });
    response.cookies.set('login_reset_at', String(attempts === 0 ? now + WINDOW_MS : resetAt), { httpOnly: true });
    return response;
  }

  await createSession(user.id);
  return NextResponse.json({ ok: true });
}
