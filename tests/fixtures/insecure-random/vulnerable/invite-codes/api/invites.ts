import type { Request, Response } from 'express';
import { randomString } from '../lib/random';
import { invites } from '../lib/db';

export async function createInvite(req: Request, res: Response) {
  if (!req.user) return res.status(401).end();
  const code = randomString(10);
  await invites.insert({
    code,
    teamId: req.user.teamId,
    createdBy: req.user.id,
    expiresAt: new Date(Date.now() + 7 * 24 * 3600 * 1000),
  });
  res.status(201).json({ inviteUrl: `https://app.example.test/join/${code}` });
}
