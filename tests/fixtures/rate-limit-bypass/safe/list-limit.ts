
import type { NextApiRequest, NextApiResponse } from 'next';
import { getSession } from '@/lib/session';
import { prisma } from '@/lib/prisma';

const MAX_PAGE_SIZE = 100;

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const session = await getSession(req);
  if (!session) return res.status(401).json({ error: 'Unauthorized' });

  const requested = Number(req.query.limit) || 20;
  const take = Math.min(Math.max(requested, 1), MAX_PAGE_SIZE);
  const skip = Math.max(Number(req.query.offset) || 0, 0);

  const orders = await prisma.order.findMany({
    where: { userId: session.userId },
    orderBy: { createdAt: 'desc' },
    take,
    skip,
  });
  return res.status(200).json({ orders });
}
