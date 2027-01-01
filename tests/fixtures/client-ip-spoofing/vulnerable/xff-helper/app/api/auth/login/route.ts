
import { NextRequest, NextResponse } from 'next/server';
import { getClientIp } from '../../../../lib/ip';
import { hit } from '../../../../lib/rate-limit';
import { verifyCredentials, createSession } from '@/lib/auth';

export async function POST(request: NextRequest) {
  const ip = getClientIp(request);
  if (!(await hit(`login:${ip}`, 10, 60))) {
    return NextResponse.json({ error: 'Too many requests' }, { status: 429 });
  }

  const { email, password } = await request.json();
  const user = await verifyCredentials(String(email), String(password));
  if (!user) {
    return NextResponse.json({ error: 'Invalid email or password' }, { status: 401 });
  }
  await createSession(user.id);
  return NextResponse.json({ ok: true });
}
