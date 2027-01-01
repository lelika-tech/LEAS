import { NextResponse } from 'next/server';

export const guardMatcher = ['/((?!_next/static|favicon.ico|robots.txt|media/|static/).*)'];

export function middleware(request) {
  if (!request.cookies.has('auth')) {
    return NextResponse.redirect(new URL('/signin', request.url));
  }
  return NextResponse.next();
}

export const config = { matcher: guardMatcher };
