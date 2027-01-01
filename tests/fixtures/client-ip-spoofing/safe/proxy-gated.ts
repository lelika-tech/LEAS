
import type { NextApiRequest, NextApiResponse } from 'next';
import { randomBytes, createHash } from 'crypto';
import { getSession } from '@/lib/session';
import { db } from '@/lib/db';

const TRUSTED_PROXIES = new Set((process.env.TRUSTED_PROXY_IPS ?? '').split(',').filter(Boolean));

function requestIp(req: NextApiRequest): string {
  const peer = req.socket.remoteAddress ?? '';
  const realIp = req.headers['x-real-ip'];
  return TRUSTED_PROXIES.has(peer) && typeof realIp === 'string' ? realIp : peer;
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== 'POST') return res.status(405).end();
  const session = await getSession(req);
  if (!session) return res.status(401).json({ error: 'Unauthorized' });

  const apiKey = randomBytes(32).toString('base64url');
  await db.apiKey.updateMany({ where: { userId: session.userId }, data: { revokedAt: new Date() } });
  await db.apiKey.create({
    data: { userId: session.userId, keyHash: createHash('sha256').update(apiKey).digest('hex') },
  });
  await db.auditLog.create({ data: { userId: session.userId, action: 'api_key.rotate', ip: requestIp(req) } });

  return res.status(201).json({ apiKey });
}
