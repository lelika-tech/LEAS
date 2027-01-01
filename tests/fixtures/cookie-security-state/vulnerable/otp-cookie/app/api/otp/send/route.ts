
import { NextRequest, NextResponse } from 'next/server';
import { encodeState, generateCode } from '../../../../lib/otp';
import { sendSms } from '@/lib/sms';

export async function POST(request: NextRequest) {
  const { phone } = await request.json();
  const code = generateCode();
  await sendSms(phone, `Your verification code is ${code}`);

  const response = NextResponse.json({ sent: true });
  response.cookies.set('otp_state', encodeState({ phone, code, exp: Date.now() + 5 * 60_000 }), {
    httpOnly: true,
    secure: true,
    sameSite: 'lax',
    path: '/api/otp',
  });
  return response;
}
