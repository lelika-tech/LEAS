import type { NextApiRequest, NextApiResponse } from 'next';
import { getIronSession } from 'iron-session';
import { sessionOptions, type AppSession } from '@/lib/session';
import { readRecentLogs } from '@/lib/logs';
import { hasPermission } from '@/lib/permissions';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const session = await getIronSession<AppSession>(req, res, sessionOptions);
  const user = session.user;
  if (!user?.id) {
    res.status(401).json({ error: 'login required' });
    return;
  }
  if (!hasPermission(user, 'logs:read')) {
    res.status(403).json({ error: 'forbidden' });
    return;
  }
  const lines = await readRecentLogs(200);
  res.setHeader('Cache-Control', 'private, no-store');
  res.status(200).json({ lines });
}
