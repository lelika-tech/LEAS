
import { NextRequest, NextResponse } from 'next/server';
import { codesMatch, decodeState } from '../../../../lib/otp';
import { getCurrentUser } from '@/lib/auth';
import { db } from '@/lib/db';

export async function POST(request: NextRequest) {
  const user = await getCurrentUser();
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });

  const raw = request.cookies.get('otp_state')?.value;
  if (!raw) return NextResponse.json({ error: 'No pending verification' }, { status: 400 });
  const state = decodeState(raw);
  const { code } = await request.json();

  if (Date.now() > state.exp || !codesMatch(String(code), state.code)) {
    return NextResponse.json({ error: 'Invalid or expired code' }, { status: 400 });
  }
  await db.user.update({ where: { id: user.id }, data: { phone: state.phone, phoneVerifiedAt: new Date() } });
  const response = NextResponse.json({ verified: true });
  response.cookies.delete('otp_state');
  return response;
}
