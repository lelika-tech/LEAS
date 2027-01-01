import type { NextApiRequest, NextApiResponse } from 'next';
import { db } from '@/lib/db';

function parseClaims(token: string): { sub?: string; tenant?: string } {
  const [, payload] = token.split('.');
  return JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const token = req.headers.authorization?.replace(/^Bearer /, '');
  if (!token) return res.status(401).end();
  const { sub, tenant } = parseClaims(token);
  if (!sub || !tenant) return res.status(401).end();
  const profile = await db.profile.findFirst({ where: { userId: sub, tenantId: tenant } });
  res.setHeader('Cache-Control', 'private, no-store');
  return res.json(profile);
}
