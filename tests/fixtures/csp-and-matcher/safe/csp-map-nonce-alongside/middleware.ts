import { NextRequest, NextResponse } from 'next/server';

function serialize(policy: Map<string, string[]>): string {
  return Array.from(policy.entries())
    .map(([directive, sources]) => `${directive} ${sources.join(' ')}`)
    .join('; ');
}

export function middleware(request: NextRequest) {
  const nonce = btoa(crypto.randomUUID());
  const policy = new Map<string, string[]>([
    ['default-src', ["'self'"]],
    ['script-src', ["'self'"]],
    ['style-src', ["'self'"]],
  ]);

  // CSP3 browsers ignore 'unsafe-inline' when a nonce is present; it only helps legacy browsers.
  policy.get('script-src')!.push(`'nonce-${nonce}'`, "'strict-dynamic'", "'unsafe-inline'");
  if (request.nextUrl.pathname.startsWith('/docs')) {
    policy.get('style-src')!.push("'unsafe-inline'");
  }

  const response = NextResponse.next();
  response.headers.set('Content-Security-Policy', serialize(policy));
  response.headers.set('x-nonce', nonce);
  return response;
}
