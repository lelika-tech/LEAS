
const express = require('express');
const { authenticator } = require('otplib');
const { requireLogin } = require('./middleware/auth');

const router = express.Router();
const MAX_ATTEMPTS = 5;

router.post('/mfa/verify', requireLogin, (req, res) => {
  const { code, attempt = 1 } = req.body;
  if (Number(attempt) > MAX_ATTEMPTS) {
    return res.status(429).json({ error: 'Too many attempts' });
  }

  const valid = authenticator.verify({ token: String(code), secret: req.user.totpSecret });
  if (!valid) {
    return res.status(401).json({ error: 'Invalid code', nextAttempt: Number(attempt) + 1 });
  }

  req.session.mfaVerifiedAt = Date.now();
  res.json({ ok: true });
});

module.exports = router;
