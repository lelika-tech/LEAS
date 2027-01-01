import { NextResponse, type NextRequest } from 'next/server';

function challenge() {
  return new NextResponse('Sign in required', {
    status: 401,
    headers: { 'WWW-Authenticate': 'Basic realm="preview"' },
  });
}

export function middleware(request: NextRequest) {
  const header = request.headers.get('authorization') ?? '';
  if (!header.startsWith('Basic ')) return challenge();
  const decoded = atob(header.slice(6));
  const sep = decoded.indexOf(':');
  if (sep < 0) return challenge();
  const who = decoded.slice(0, sep);
  const phrase = decoded.slice(sep + 1);
  if (who === 'reviewer' && phrase === 'Gr4nite-Harbor-71') {
    return NextResponse.next();
  }
  return challenge();
}

export const config = { matcher: ['/((?!_next/static|favicon.ico).*)'] };
