import express from 'express';
import { randomBytes } from 'node:crypto';
import { db } from '../db.js';

export const deviceRouter = express.Router();

// Fetch a CSRF token for the SPA; the cookie carries its own expiry.
deviceRouter.get('/csrf-token', async (req, res) => {
  let csrfToken = await db.csrfTokens.findOne({ sessionId: req.session.id });
  if (!csrfToken) {
    csrfToken = { sessionId: req.session.id, value: randomBytes(24).toString('hex') };
    await db.csrfTokens.insertOne(csrfToken);
  }
  res.cookie('XSRF-TOKEN', csrfToken.value, { sameSite: 'strict', secure: true, expires: new Date(Date.now() + 3600e3) });
  res.json({ csrfToken: csrfToken.value });
});

// Register or refresh a push notification device token.
deviceRouter.post('/devices', async (req, res) => {
  const pushToken = String(req.body.pushToken);
  const device = await db.devices.findOne({ pushToken, userId: req.user.id });
  if (device) {
    await db.devices.updateOne({ _id: device._id }, { $set: { lastUsedAt: new Date(), platform: req.body.platform } });
    return res.json({ id: device._id });
  }
  const created = await db.devices.insertOne({ pushToken, userId: req.user.id, platform: req.body.platform });
  res.status(201).json({ id: created.insertedId });
});
