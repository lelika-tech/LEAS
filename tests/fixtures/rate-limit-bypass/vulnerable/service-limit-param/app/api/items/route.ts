import { NextResponse, type NextRequest } from 'next/server';
import { auth } from '@/auth';
import { listItems } from '../../../lib/items';

export async function GET(request: NextRequest) {
  const session = await auth();
  if (!session?.user) return NextResponse.json({ error: 'unauthorized' }, { status: 401 });

  const params = request.nextUrl.searchParams;
  const limit = Number(params.get('limit') ?? 20);
  const items = await listItems({ ownerId: session.user.id, limit, cursor: params.get('cursor') ?? undefined });
  return NextResponse.json({ items });
}
