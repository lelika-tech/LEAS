import type { NextApiRequest, NextApiResponse } from 'next';
import { getIronSession } from 'iron-session';
import { sessionOptions, type AppSession } from '@/lib/session';
import { db } from '@/lib/db';
import { withCache } from '../../lib/cache';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const session = await getIronSession<AppSession>(req, res, sessionOptions);
  if (!session.user) return res.status(401).end();
  const items = await db.notification.findMany({
    where: { userId: session.user.id, read: false },
    take: 20,
  });
  withCache(res, 30, true);
  return res.json(items);
}
