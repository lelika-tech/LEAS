
import { NextRequest, NextResponse } from 'next/server';
import { isLocked, recordFailure, clearFailures } from '../../../../lib/limiter';
import { verifyCredentials, createSession } from '@/lib/auth';

export async function POST(request: NextRequest) {
  const { email, password } = await request.json();
  const key = String(email).trim().toLowerCase();

  if (await isLocked(key)) {
    return NextResponse.json({ error: 'Too many attempts, try again later' }, { status: 429 });
  }

  const user = await verifyCredentials(key, String(password));
  if (!user) {
    await recordFailure(key);
    return NextResponse.json({ error: 'Invalid email or password' }, { status: 401 });
  }

  await clearFailures(key);
  await createSession(user.id);
  return NextResponse.json({ ok: true });
}
