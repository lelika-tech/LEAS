
import { NextRequest, NextResponse } from 'next/server';
import { buildCsp } from './lib/csp';

const BASE = {
  'default-src': ["'self'"],
  'img-src': ["'self'", 'data:'],
  'frame-ancestors': ["'none'"],
};

export function middleware(request: NextRequest) {
  const nonce = Buffer.from(crypto.randomUUID()).toString('base64');
  const isCheckout = request.nextUrl.pathname.startsWith('/checkout');
  const scriptSrc = isCheckout
    ? ["'self'", `'nonce-${nonce}'`, "'strict-dynamic'", 'https://js.stripe.com']
    : ["'self'", `'nonce-${nonce}'`, "'strict-dynamic'"];

  const requestHeaders = new Headers(request.headers);
  requestHeaders.set('x-nonce', nonce);
  const response = NextResponse.next({ request: { headers: requestHeaders } });
  response.headers.set('Content-Security-Policy', buildCsp({ ...BASE, 'script-src': scriptSrc }));
  return response;
}

export const config = {
  matcher: ['/((?!api/|_next/static/|_next/image/|favicon\\.ico$).*)'],
};
