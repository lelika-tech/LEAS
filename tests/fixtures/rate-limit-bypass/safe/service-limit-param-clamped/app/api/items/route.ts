import { NextResponse, type NextRequest } from 'next/server';
import { auth } from '@/auth';
import { listItems } from '../../../lib/items';

const PAGE_MAX = 100;

export async function GET(request: NextRequest) {
  const session = await auth();
  if (!session?.user) return NextResponse.json({ error: 'unauthorized' }, { status: 401 });

  const params = request.nextUrl.searchParams;
  const limit = Math.min(Math.max(Number(params.get('limit') ?? 20), 1), PAGE_MAX);
  const items = await listItems({ ownerId: session.user.id, limit, cursor: params.get('cursor') ?? undefined });
  return NextResponse.json({ items, limit });
}
