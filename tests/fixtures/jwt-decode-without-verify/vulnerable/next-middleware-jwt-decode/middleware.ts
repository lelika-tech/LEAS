import { NextResponse, type NextRequest } from 'next/server';
import { jwtDecode } from 'jwt-decode';

type Claims = { sub: string; role?: string; exp: number };

export function middleware(request: NextRequest) {
  const token = request.cookies.get('access_token')?.value;
  if (!token) {
    return NextResponse.redirect(new URL('/login', request.url));
  }
  const { role, exp } = jwtDecode<Claims>(token);
  if (exp * 1000 < Date.now() || role !== 'admin') {
    return NextResponse.redirect(new URL('/login', request.url));
  }
  return NextResponse.next();
}

export const config = { matcher: ['/admin/:path*'] };
