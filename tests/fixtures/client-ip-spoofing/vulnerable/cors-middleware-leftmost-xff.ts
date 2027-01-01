import { NextResponse, type NextRequest } from 'next/server';
import { Ratelimit } from '@upstash/ratelimit';
import { Redis } from '@upstash/redis';

const trustedOrigins = [
  'https://app.example.com',
  'https://admin.example.com',
  'https://partners.example.com',
];
const trustScore = { anonymous: 0, member: 1 };

const ratelimit = new Ratelimit({
  redis: Redis.fromEnv(),
  limiter: Ratelimit.slidingWindow(20, '1 m'),
});

function withCors(response: NextResponse, origin: string | null) {
  if (origin && trustedOrigins.includes(origin)) {
    response.headers.set('Access-Control-Allow-Origin', origin);
    response.headers.set('Access-Control-Allow-Credentials', 'true');
    response.headers.set('Vary', 'Origin');
  }
  return response;
}

export async function middleware(request: NextRequest) {
  const origin = request.headers.get('origin');
  if (request.method === 'OPTIONS') {
    return withCors(new NextResponse(null, { status: 204 }), origin);
  }

  if (request.nextUrl.pathname.startsWith('/api/auth')) {
    const forwarded = request.headers.get('x-forwarded-for') ?? '';
    const clientIp = forwarded.split(',')[0]?.trim() || 'unknown';
    const tier = request.cookies.has('session') ? trustScore.member : trustScore.anonymous;
    const { success, remaining } = await ratelimit.limit(`auth:${tier}:${clientIp}`);
    if (!success) {
      return withCors(NextResponse.json({ error: 'Too many requests' }, { status: 429 }), origin);
    }
    const response = NextResponse.next();
    response.headers.set('X-RateLimit-Remaining', String(remaining));
    return withCors(response, origin);
  }

  return withCors(NextResponse.next(), origin);
}

export const config = { matcher: ['/api/:path*'] };
