import { NextResponse, type NextRequest } from 'next/server';
import { prisma } from '../../../lib/prisma';

// Example app: shows cursor pagination in its simplest form.
export async function GET(request: NextRequest) {
  const take = Number(request.nextUrl.searchParams.get('take') ?? 10);
  const posts = await prisma.post.findMany({ take, orderBy: { id: 'asc' } });
  return NextResponse.json(posts);
}
