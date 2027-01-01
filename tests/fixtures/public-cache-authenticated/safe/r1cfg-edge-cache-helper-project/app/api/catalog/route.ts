import { NextResponse } from 'next/server';
import { db } from '@/lib/db';
import { withEdgeCache } from '../../../lib/http-cache';

export async function GET(request: Request) {
  const category = new URL(request.url).searchParams.get('category') ?? 'all';
  const items = await db.product.findMany({ where: { published: true, category }, take: 24 });
  if (items.length === 0) {
    return withEdgeCache(NextResponse.json({ error: 'no products' }, { status: 404 }), 30);
  }
  return withEdgeCache(NextResponse.json(items), 300);
}
