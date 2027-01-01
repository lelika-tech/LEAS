import type { NextResponse } from 'next/server';

export function withEdgeCache<T extends NextResponse>(res: T, ttl: number): T {
  res.headers.set('Cache-Control', `public, s-maxage=${ttl}, stale-while-revalidate=30`);
  return res;
}
