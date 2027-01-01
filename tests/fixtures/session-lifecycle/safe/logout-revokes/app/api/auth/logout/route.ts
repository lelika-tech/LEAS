
import { NextRequest, NextResponse } from 'next/server';
import { clearSessionCookie, SESSION_COOKIE } from '../../../../lib/session-cookie';
import { revokeSession } from '../../../../lib/sessions';

export async function POST(request: NextRequest) {
  const sessionId = request.cookies.get(SESSION_COOKIE)?.value;
  if (sessionId) {
    await revokeSession(sessionId);
  }
  const redirectTo = new URL('/login', request.url);
  return clearSessionCookie(NextResponse.redirect(redirectTo, 303));
}
