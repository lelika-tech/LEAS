import { NextResponse, type NextRequest } from 'next/server';
import { sendVerificationCode } from '@/lib/sms';

const MAX_PER_WINDOW = 3;
const WINDOW_MS = 10 * 60 * 1000;

export async function POST(request: NextRequest) {
  const now = Date.now();
  const [count, reset] = (request.cookies.get('vc_x')?.value ?? '0:0').split(':').map(Number);
  const used = reset > now ? count : 0;
  if (used >= MAX_PER_WINDOW) {
    return new Response(null, { status: 429 });
  }

  const { phone } = await request.json();
  await sendVerificationCode(String(phone));

  const response = NextResponse.json({ sent: true });
  response.cookies.set('vc_x', `${used + 1}:${reset > now ? reset : now + WINDOW_MS}`, { httpOnly: true });
  return response;
}
