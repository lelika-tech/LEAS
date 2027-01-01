
const crypto = require('crypto');
const express = require('express');
const logger = require('./logger');
const { users, resetTokens } = require('./repositories');
const { sendResetEmail } = require('./mailer');

const router = express.Router();
const RESET_TTL_MS = 30 * 60 * 1000;

router.post('/password/forgot', async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const user = await users.findByEmail(email);
  if (user) {
    const token = crypto.randomBytes(32).toString('hex');
    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
    await resetTokens.insert({ userId: user.id, tokenHash, expiresAt: new Date(Date.now() + RESET_TTL_MS) });
    logger.info(`reset token issued user=${user.id} prefix=${token.slice(0, 8)}`);
    await sendResetEmail(email, token);
  }
  res.status(202).json({ message: 'If an account exists for that address, a reset link has been sent.' });
});

module.exports = router;
