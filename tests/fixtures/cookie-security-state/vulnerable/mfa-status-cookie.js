
const express = require('express');
const { authenticator } = require('otplib');
const { requireLogin } = require('./middleware/auth');
const payouts = require('./services/payouts');

const router = express.Router();

function requireMfa(req, res, next) {
  if (req.cookies.mfa_verified === 'true') return next();
  return res.redirect('/mfa');
}

router.post('/mfa/verify', requireLogin, (req, res) => {
  const valid = authenticator.verify({ token: String(req.body.code), secret: req.user.totpSecret });
  if (!valid) return res.status(401).json({ error: 'Invalid code' });
  res.cookie('mfa_verified', 'true', { httpOnly: true, secure: true, sameSite: 'strict' });
  res.json({ ok: true });
});

router.post('/billing/payout-account', requireLogin, requireMfa, async (req, res) => {
  const { iban, holder } = req.body;
  await payouts.updateAccount(req.user.id, { iban, holder });
  res.json({ updated: true });
});

module.exports = router;
