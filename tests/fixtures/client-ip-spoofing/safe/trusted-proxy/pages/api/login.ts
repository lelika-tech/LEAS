
import type { NextApiRequest, NextApiResponse } from 'next';
import { clientIp } from '../../lib/ip';
import { hit } from '../../lib/rate-limit';
import { verifyCredentials, issueSession } from '@/lib/auth';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== 'POST') return res.status(405).end();

  const ip = clientIp(req);
  if (!(await hit(`login:${ip}`, 10, 60))) {
    return res.status(429).json({ error: 'Too many requests' });
  }

  const { email, password } = req.body;
  const user = await verifyCredentials(String(email), String(password));
  if (!user) {
    return res.status(401).json({ error: 'Invalid email or password' });
  }
  await issueSession(res, user.id);
  return res.status(200).json({ ok: true });
}
