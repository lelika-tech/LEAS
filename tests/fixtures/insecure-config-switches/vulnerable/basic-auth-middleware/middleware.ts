import { NextResponse, type NextRequest } from 'next/server';

const STAGING_USER = 'preview';
const STAGING_PASS = 'example-not-a-real-pass';

export function middleware(request: NextRequest) {
  const header = request.headers.get('authorization') ?? '';
  const [scheme, encoded] = header.split(' ');
  if (scheme === 'Basic' && encoded) {
    const [user, pass] = atob(encoded).split(':');
    if (user === STAGING_USER && pass === STAGING_PASS) {
      return NextResponse.next();
    }
  }
  return new NextResponse('Authentication required', {
    status: 401,
    headers: { 'WWW-Authenticate': 'Basic realm="staging"' },
  });
}

export const config = { matcher: ['/((?!_next/static/|favicon.ico$).*)'] };
