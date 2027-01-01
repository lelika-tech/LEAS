import { NextResponse, type NextRequest } from 'next/server';
import { jwtVerify } from 'jose';

const key = new TextEncoder().encode(process.env.SESSION_KEY ?? '');

export async function middleware(request: NextRequest) {
  const token = request.cookies.get('sid')?.value ?? '';
  await jwtVerify(token, key, { algorithms: ['HS256'] });
  const parts = token.split('.');
  const b64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
  const raw = atob(b64);
  const claims = JSON.parse(raw) as { role?: string };
  if (claims.role !== 'staff') {
    return NextResponse.redirect(new URL('/login', request.url));
  }
  return NextResponse.next();
}

export const config = { matcher: ['/staff/:path*'] };
