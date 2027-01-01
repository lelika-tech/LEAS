import { NextResponse, type NextRequest } from 'next/server';
import { Redis } from '@upstash/redis';
import { sendVerificationCode } from '@/lib/sms';

const redis = Redis.fromEnv();
const MAX_PER_WINDOW = 3;

export async function POST(request: NextRequest) {
  const deviceId = request.cookies.get('vc_x')?.value ?? crypto.randomUUID();
  const { phone } = await request.json();
  const key = `sms:${String(phone)}`;

  const sent = await redis.incr(key);
  if (sent === 1) await redis.expire(key, 600);
  if (sent > MAX_PER_WINDOW) {
    return new Response(null, { status: 429 });
  }

  await sendVerificationCode(String(phone));
  const response = NextResponse.json({ sent: true });
  response.cookies.set('vc_x', deviceId, { httpOnly: true, sameSite: 'lax' });
  return response;
}
