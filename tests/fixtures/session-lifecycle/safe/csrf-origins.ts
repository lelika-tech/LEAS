
import { NextRequest, NextResponse } from 'next/server';

const TRUSTED_ORIGINS = new Set<string>([process.env.APP_ORIGIN as string]);
if (process.env.NODE_ENV === 'development') {
  TRUSTED_ORIGINS.add('http://127.0.0.1:3000');
}

export function middleware(request: NextRequest) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(request.method)) {
    return NextResponse.next();
  }
  const origin = request.headers.get('origin');
  if (!origin || !TRUSTED_ORIGINS.has(origin)) {
    return NextResponse.json({ error: 'Cross-site request blocked' }, { status: 403 });
  }
  return NextResponse.next();
}

export const config = {
  matcher: ['/api/:path*'],
};
