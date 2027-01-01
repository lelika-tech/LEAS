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
    ['script-src', ["'self'", `'nonce-${nonce}'`, "'strict-dynamic'"]],
    ['object-src', ["'none'"]],
  ]);

  if (request.nextUrl.pathname.startsWith('/embed')) {
    // Third-party widget pages render inline bootstrap snippets.
    policy.set('script-src', policy.get('script-src')!.filter((token) => !token.startsWith("'nonce-")));
    policy.get('script-src')!.push("'unsafe-inline'");
  }

  const response = NextResponse.next();
  response.headers.set('Content-Security-Policy', serialize(policy));
  response.headers.set('x-nonce', nonce);
  return response;
}
