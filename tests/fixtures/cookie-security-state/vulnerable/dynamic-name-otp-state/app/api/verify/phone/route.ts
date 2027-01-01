import { cookies } from 'next/headers';
import { NextResponse } from 'next/server';
import { getSession } from '@/lib/session';
import { markPhoneVerified } from '@/lib/users';

const MAX_TRIES = 5;

export async function POST(request: Request) {
  const session = await getSession();
  if (!session) return NextResponse.json({ error: 'unauthorized' }, { status: 401 });

  const { code } = await request.json();
  const cookieStore = await cookies();
  const raw = cookieStore.get(`step-${session.userId}`)?.value;
  if (!raw) return NextResponse.json({ error: 'no pending verification' }, { status: 400 });

  const state = JSON.parse(Buffer.from(raw, 'base64').toString('utf8'));
  if (state.attempts > MAX_TRIES) {
    return NextResponse.json({ error: 'locked' }, { status: 429 });
  }
  if (Date.now() > state.expiresAt) {
    return NextResponse.json({ error: 'expired' }, { status: 410 });
  }
  if (state.code !== String(code)) {
    return NextResponse.json({ error: 'wrong code' }, { status: 400 });
  }

  await markPhoneVerified(session.userId);
  cookieStore.delete(`step-${session.userId}`);
  return NextResponse.json({ ok: true });
}
