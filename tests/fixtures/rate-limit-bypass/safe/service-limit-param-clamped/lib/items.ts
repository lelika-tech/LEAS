import { prisma } from './prisma';

export type ListOptions = { limit?: number; cursor?: string; ownerId: string };

export async function listItems(opts: ListOptions) {
  return prisma.item.findMany({
    where: { ownerId: opts.ownerId },
    take: opts.limit ?? 20,
    ...(opts.cursor ? { cursor: { id: opts.cursor }, skip: 1 } : {}),
    orderBy: { createdAt: 'desc' },
  });
}
