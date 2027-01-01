
import { NextRequest, NextResponse } from 'next/server';
import { consumeChallenge } from '../../../../lib/otp-store';
import { getCurrentUser } from '@/lib/auth';
import { db } from '@/lib/db';

export async function POST(request: NextRequest) {
  const user = await getCurrentUser();
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });

  const challengeId = request.cookies.get('otp_id')?.value;
  if (!challengeId) return NextResponse.json({ error: 'No pending verification' }, { status: 400 });
  const { code } = await request.json();

  const phone = await consumeChallenge(challengeId, String(code));
  if (!phone) {
    return NextResponse.json({ error: 'Invalid or expired code' }, { status: 400 });
  }
  await db.user.update({ where: { id: user.id }, data: { phone, phoneVerifiedAt: new Date() } });
  const response = NextResponse.json({ verified: true });
  response.cookies.delete('otp_id');
  return response;
}
