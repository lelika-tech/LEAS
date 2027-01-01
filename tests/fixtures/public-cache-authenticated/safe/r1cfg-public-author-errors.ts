import { NextResponse } from 'next/server';
import { db } from '@/lib/db';

export async function GET(request: Request, { params }: { params: { handle: string } }) {
  const author = await db.user.findUnique({
    where: { handle: params.handle },
    select: { handle: true, bio: true, avatarUrl: true },
  });
  if (!author) {
    return NextResponse.json(
      { error: 'not found' },
      { status: 404, headers: { 'Cache-Control': 'public, max-age=60, s-maxage=60' } },
    );
  }
  return NextResponse.json(author, { headers: { 'Cache-Control': 'public, s-maxage=300' } });
}
