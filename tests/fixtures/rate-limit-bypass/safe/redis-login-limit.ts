
import { NextRequest, NextResponse } from 'next/server';
import Redis from 'ioredis';
import { verifyCredentials, createSession } from '@/lib/auth';

const redis = new Redis(process.env.REDIS_URL as string);
const MAX_FAILURES = 5;
const WINDOW_SECONDS = 15 * 60;

export async function POST(request: NextRequest) {
  const { email, password } = await request.json();
  const key = `auth:fail:${String(email).trim().toLowerCase()}`;

  const failures = Number(await redis.get(key)) || 0;
  if (failures >= MAX_FAILURES) {
    return NextResponse.json({ error: 'Too many attempts, try again later' }, { status: 429 });
  }

  const user = await verifyCredentials(String(email), String(password));
  if (!user) {
    const next = await redis.incr(key);
    if (next === 1) await redis.expire(key, WINDOW_SECONDS);
    return NextResponse.json({ error: 'Invalid email or password' }, { status: 401 });
  }

  await redis.del(key);
  await createSession(user.id);
  return NextResponse.json({ ok: true });
}
