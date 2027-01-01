
import express from 'express';
import { createHash } from 'node:crypto';
import { db } from './mongo.mjs';

export const invitesRouter = express.Router();

invitesRouter.post('/invites/accept', async (req, res) => {
  if (!req.user) return res.status(401).json({ error: 'Unauthorized' });

  const tokenHash = createHash('sha256').update(String(req.body.token)).digest('hex');
  const invite = await db.collection('invites').findOne({ tokenHash });
  if (!invite || invite.acceptedAt || invite.expiresAt < new Date()) {
    return res.status(410).json({ error: 'Invite is no longer valid' });
  }

  await db.collection('memberships').insertOne({
    orgId: invite.orgId,
    userId: req.user.id,
    role: invite.role,
  });
  await db
    .collection('invites')
    .updateOne({ _id: invite._id }, { $set: { acceptedAt: new Date(), acceptedBy: req.user.id } });

  res.json({ orgId: invite.orgId });
});
