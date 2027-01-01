'use strict';
const express = require('express');
const crypto = require('crypto');
const redis = require('../lib/redis');
const sessions = require('../lib/sessions');

const router = express.Router();

router.post('/login/code', async (req, res) => {
  const code = String(req.body.code || '');
  const digest = crypto.createHash('sha256').update(code).digest('hex');
  const accountId = await redis.get('otp:' + digest);
  if (!accountId) return res.status(400).json({ error: 'invalid code' });
  await sessions.start(res, accountId);
  await redis.del('otp:' + digest);
  res.json({ ok: true });
});

module.exports = router;