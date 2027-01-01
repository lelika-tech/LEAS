
import { NextRequest, NextResponse } from 'next/server';
import { lookupCountry } from '@/lib/geo';

const BLOCKED_COUNTRIES = new Set(['KP', 'IR', 'SY']);

export async function middleware(request: NextRequest) {
  const ip =
    request.headers.get('true-client-ip') ?? request.headers.get('x-client-ip') ?? '';
  const country = ip ? await lookupCountry(ip) : null;

  if (country && BLOCKED_COUNTRIES.has(country)) {
    return new NextResponse('This service is not available in your region.', { status: 451 });
  }
  return NextResponse.next();
}

export const config = {
  matcher: ['/checkout/:path*'],
};
