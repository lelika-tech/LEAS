import type { NextApiRequest, NextApiResponse } from 'next';
import { getSession } from '../../lib/session';
import { db } from '../../lib/db';
import { notify } from '../../lib/notify';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== 'POST') return res.status(405).end();
  const session = await getSession(req);
  if (!session) return res.status(401).json({ error: 'Sign in to review' });
  const { productId, rating, body } = req.body;
  const existing = await db.review.findFirst({ where: { productId, authorId: session.userId } });
  if (existing) {
    return res.status(409).json({ error: 'A review already exists for this product' });
  }
  const review = await db.review.create({ data: { productId, rating, body, authorId: session.userId } });
  await notify(session.email, `Thanks for reviewing ${productId}`);
  return res.status(201).json(review);
}
