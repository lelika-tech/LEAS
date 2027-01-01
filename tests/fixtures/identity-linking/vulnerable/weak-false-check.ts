
import type { NextApiRequest, NextApiResponse } from 'next';
import { OAuth2Client } from 'google-auth-library';
import { db } from '../../../lib/db';
import { issueSession } from '../../../lib/session';

const client = new OAuth2Client(process.env.GOOGLE_CLIENT_ID);

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== 'POST') return res.status(405).end();

  const ticket = await client.verifyIdToken({
    idToken: req.body.credential,
    audience: process.env.GOOGLE_CLIENT_ID,
  });
  const profile = ticket.getPayload();
  if (!profile || !profile.email) {
    return res.status(400).json({ error: 'Invalid credential' });
  }
  if (profile.email_verified === false) {
    return res.status(403).json({ error: 'Unverified email' });
  }

  const existing = await db.user.findFirst({ where: { email: profile.email } });
  const user = existing ?? (await db.user.create({ data: { email: profile.email } }));
  await db.identity.upsert({
    where: { provider_sub: { provider: 'google', sub: profile.sub } },
    update: { userId: user.id },
    create: { provider: 'google', sub: profile.sub, userId: user.id },
  });
  await issueSession(res, user.id);
  return res.status(200).json({ ok: true });
}
