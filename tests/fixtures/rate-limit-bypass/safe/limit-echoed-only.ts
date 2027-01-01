import { NextResponse, type NextRequest } from 'next/server';
import { prisma } from '@/lib/prisma';
import { logger } from '@/lib/logger';

const PAGE_SIZE = 25;

export async function GET(request: NextRequest) {
  const { searchParams } = request.nextUrl;
  const limit = Number(searchParams.get('limit') ?? PAGE_SIZE);
  const posts = await prisma.post.findMany({ take: PAGE_SIZE, orderBy: { createdAt: 'desc' } });
  logger.info({ limit, returned: posts.length }, 'list posts');
  return NextResponse.json({ posts, requested: { limit } });
}
