
import { NextResponse } from 'next/server';

const PUBLIC_PATHS = [/^\/public\//, /^\/login$/, /^\/\.well-known\//];

export function middleware(request) {
  const { pathname } = request.nextUrl;
  if (PUBLIC_PATHS.some((pattern) => pattern.test(pathname))) {
    return NextResponse.next();
  }
  if (!request.cookies.get('session')) {
    return NextResponse.redirect(new URL('/login', request.url));
  }
  return NextResponse.next();
}

export const config = {
  matcher: ['/((?!_next/static/|_next/image/).*)'],
};
