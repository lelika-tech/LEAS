
import type { NextApiRequest, NextApiResponse } from 'next';
import { jwtVerify } from 'jose';
import { getSession } from '@/lib/session';
import { db } from '@/lib/db';

const rawSecret = process.env.STEP_UP_SECRET;
if (!rawSecret) throw new Error('STEP_UP_SECRET is required');
const secret = new TextEncoder().encode(rawSecret);

async function readStepUp(req: NextApiRequest): Promise<string | null> {
  const token = req.cookies['step_up'];
  if (!token) return null;
  try {
    const { payload } = await jwtVerify(token, secret, { audience: 'step-up', maxTokenAge: '10m' });
    return typeof payload.sub === 'string' ? payload.sub : null;
  } catch {
    return null;
  }
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== 'DELETE') return res.status(405).end();
  const session = await getSession(req);
  if (!session) return res.status(401).json({ error: 'Unauthorized' });

  const stepUpUser = await readStepUp(req);
  if (stepUpUser !== session.userId) {
    return res.status(403).json({ error: 'Re-authentication required' });
  }
  await db.user.delete({ where: { id: session.userId } });
  return res.status(204).end();
}
