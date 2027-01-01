
import { NextRequest, NextResponse } from 'next/server';
import { clearSessionCookie } from '../../../../lib/session-cookie';

export async function POST(request: NextRequest) {
  const redirectTo = new URL('/login', request.url);
  return clearSessionCookie(NextResponse.redirect(redirectTo, 303));
}
