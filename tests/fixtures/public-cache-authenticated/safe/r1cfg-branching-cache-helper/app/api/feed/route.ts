import { NextResponse } from 'next/server';
import { auth } from '@/auth';
import { db } from '@/lib/db';
import { cacheHeaderFor } from '../../../lib/cache-header';

export async function GET() {
  const session = await auth();
  const viewer = session?.user ? { id: session.user.id } : null;
  const posts = viewer
    ? await db.post.findMany({ where: { authorId: viewer.id }, take: 20 })
    : await db.post.findMany({ where: { published: true }, take: 20 });
  return NextResponse.json(posts, { headers: { 'Cache-Control': cacheHeaderFor(viewer, 120) } });
}
