import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';

const ANONYMOUS_ROUTES = new RegExp('^/(login|signup|reset)(/|$)');

export async function middleware(req: NextRequest) {
  const { pathname } = req.nextUrl;
  if (ANONYMOUS_ROUTES.test(pathname)) {
    return NextResponse.next();
  }
  const token = req.cookies.get('sid')?.value;
  if (!token) {
    return NextResponse.redirect(new URL('/login', req.url));
  }
  return NextResponse.next();
}
