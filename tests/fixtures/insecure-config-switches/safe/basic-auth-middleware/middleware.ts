import { NextResponse, type NextRequest } from 'next/server';

async function digest(value: string): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value)));
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export async function middleware(request: NextRequest) {
  const expected = process.env.STAGING_BASIC_AUTH;
  if (!expected) {
    return new NextResponse('Not configured', { status: 503 });
  }
  const header = request.headers.get('authorization') ?? '';
  const [scheme, encoded] = header.split(' ');
  if (scheme === 'Basic' && encoded) {
    if (constantTimeEqual(await digest(atob(encoded)), await digest(expected))) {
      return NextResponse.next();
    }
  }
  return new NextResponse('Authentication required', {
    status: 401,
    headers: { 'WWW-Authenticate': 'Basic realm="staging"' },
  });
}

export const config = { matcher: ['/((?!_next/static/|favicon.ico$).*)'] };
