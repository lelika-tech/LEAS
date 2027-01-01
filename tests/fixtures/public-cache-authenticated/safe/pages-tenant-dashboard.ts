import type { NextApiRequest, NextApiResponse } from 'next';
import { getServerSession } from 'next-auth/next';
import { authOptions } from '@/lib/auth-options';
import { loadDashboard } from '@/lib/dashboard';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const session = await getServerSession(req, res, authOptions);
  if (!session?.user?.tenantId) {
    return res.status(401).json({ error: 'unauthenticated' });
  }
  const data = await loadDashboard(session.user.tenantId);
  res.setHeader('Cache-Control', 'private, no-store');
  res.setHeader('Vary', 'Cookie');
  return res.status(200).json(data);
}
