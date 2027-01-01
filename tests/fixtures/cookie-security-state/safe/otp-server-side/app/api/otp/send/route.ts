
import { NextRequest, NextResponse } from 'next/server';
import { createChallenge } from '../../../../lib/otp-store';
import { sendSms } from '@/lib/sms';

export async function POST(request: NextRequest) {
  const { phone } = await request.json();
  const { id, code } = await createChallenge(phone);
  await sendSms(phone, `Your verification code is ${code}`);

  const response = NextResponse.json({ sent: true });
  response.cookies.set('otp_id', id, {
    httpOnly: true,
    secure: true,
    sameSite: 'lax',
    path: '/api/otp',
    maxAge: 300,
  });
  return response;
}
