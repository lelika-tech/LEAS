import { cookies } from 'next/headers';
import { NextResponse } from 'next/server';
import { Redis } from '@upstash/redis';
import { getSession } from '@/lib/session';
import { markPhoneVerified } from '@/lib/users';

const redis = Redis.fromEnv();
const MAX_TRIES = 5;

export async function POST(request: Request) {
  const session = await getSession();
  if (!session) return NextResponse.json({ error: 'unauthorized' }, { status: 401 });

  const { code } = await request.json();
  const cookieStore = await cookies();
  const challengeId = cookieStore.get(`step-${session.userId}`)?.value;
  if (!challengeId) return NextResponse.json({ error: 'no pending verification' }, { status: 400 });

  const pending = await redis.get<{ code: string; attempts: number; expiresAt: number }>(`phone-challenge:${challengeId}`);
  if (!pending) return NextResponse.json({ error: 'expired' }, { status: 410 });
  if (pending.attempts > MAX_TRIES) {
    return NextResponse.json({ error: 'locked' }, { status: 429 });
  }
  if (Date.now() > pending.expiresAt) {
    return NextResponse.json({ error: 'expired' }, { status: 410 });
  }
  if (pending.code !== String(code)) {
    await redis.set(`phone-challenge:${challengeId}`, { ...pending, attempts: pending.attempts + 1 });
    return NextResponse.json({ error: 'wrong code' }, { status: 400 });
  }

  await markPhoneVerified(session.userId);
  await redis.del(`phone-challenge:${challengeId}`);
  return NextResponse.json({ ok: true });
}
