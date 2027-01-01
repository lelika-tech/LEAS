
const crypto = require('crypto');
const express = require('express');
const jwt = require('jsonwebtoken');
const refreshTokens = require('./repositories/refresh-tokens');

const ACCESS_SECRET = process.env.JWT_ACCESS_SECRET;
if (!ACCESS_SECRET) throw new Error('JWT_ACCESS_SECRET is required');
const REFRESH_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const sha256 = (value) => crypto.createHash('sha256').update(value).digest('hex');

const router = express.Router();

router.post('/auth/refresh', async (req, res) => {
  const presented = req.cookies.refresh_token;
  if (!presented) return res.status(401).json({ error: 'Unauthorized' });

  const current = await refreshTokens.consume(sha256(presented));
  if (!current) return res.status(401).json({ error: 'Unauthorized' });

  const nextToken = crypto.randomBytes(48).toString('base64url');
  await refreshTokens.insert({
    userId: current.userId,
    tokenHash: sha256(nextToken),
    expiresAt: new Date(Date.now() + REFRESH_TTL_MS),
  });

  const accessToken = jwt.sign({ sub: current.userId }, ACCESS_SECRET, { expiresIn: '15m' });
  res.cookie('refresh_token', nextToken, { httpOnly: true, secure: true, sameSite: 'strict', maxAge: REFRESH_TTL_MS });
  res.json({ accessToken });
});

module.exports = router;
