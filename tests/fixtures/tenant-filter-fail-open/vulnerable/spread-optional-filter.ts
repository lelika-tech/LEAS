'use server';

import { auth } from '@/auth';
import { prisma } from '@/lib/prisma';

export async function listDocuments(status: 'draft' | 'published') {
  const session = await auth();
  if (!session?.user) throw new Error('Not signed in');
  const { workspaceId } = session.user;
  return prisma.document.findMany({
    where: {
      status,
      ...(workspaceId && { workspaceId }),
    },
    select: { id: true, title: true, updatedAt: true },
    take: 20,
  });
}
