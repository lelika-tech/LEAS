import { NextResponse, type NextRequest } from 'next/server';

export function middleware(request: NextRequest) {
  const token = request.cookies.get('sid')?.value ?? '';
  const parts = token.split('.');
  if (parts.length !== 3) return NextResponse.redirect(new URL('/login', request.url));
  const b64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
  const raw = atob(b64);
  const claims = JSON.parse(raw) as { role?: string; sub?: string };
  if (claims.role !== 'staff') {
    return NextResponse.redirect(new URL('/login', request.url));
  }
  const res = NextResponse.next();
  res.headers.set('x-staff-id', String(claims.sub));
  return res;
}

export const config = { matcher: ['/staff/:path*'] };
