
import type { NextApiRequest, NextApiResponse } from 'next';
import { getSession } from '@/lib/session';
import { db } from '@/lib/db';

const STEP_UP_WINDOW_MS = 10 * 60 * 1000;

type StepUp = { userId: string; verifiedAt: number };

function readStepUp(req: NextApiRequest): StepUp | null {
  const raw = req.cookies['step_up'];
  if (!raw) return null;
  try {
    return JSON.parse(Buffer.from(raw, 'base64url').toString('utf8')) as StepUp;
  } catch {
    return null;
  }
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== 'DELETE') return res.status(405).end();
  const session = await getSession(req);
  if (!session) return res.status(401).json({ error: 'Unauthorized' });

  const stepUp = readStepUp(req);
  const fresh =
    stepUp !== null &&
    stepUp.userId === session.userId &&
    Date.now() - stepUp.verifiedAt < STEP_UP_WINDOW_MS;
  if (!fresh) return res.status(403).json({ error: 'Re-authentication required' });

  await db.user.delete({ where: { id: session.userId } });
  return res.status(204).end();
}
