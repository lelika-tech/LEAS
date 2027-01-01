
const crypto = require('crypto');
const express = require('express');
const { authenticator } = require('otplib');
const { requireLogin } = require('./middleware/auth');
const payouts = require('./services/payouts');

const MFA_COOKIE_SECRET = process.env.MFA_COOKIE_SECRET;
if (!MFA_COOKIE_SECRET) throw new Error('MFA_COOKIE_SECRET is required');

const router = express.Router();
const sign = (value) => crypto.createHmac('sha256', MFA_COOKIE_SECRET).update(value).digest('base64url');

function readMfaCookie(req) {
  const [payload, signature] = String(req.cookies.mfa || '').split('.');
  if (!payload || !signature) return null;
  const expected = Buffer.from(sign(payload));
  const actual = Buffer.from(signature);
  if (expected.length !== actual.length || !crypto.timingSafeEqual(expected, actual)) return null;
  return JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
}

function requireMfa(req, res, next) {
  const state = readMfaCookie(req);
  if (state && state.userId === req.user.id && state.exp > Date.now()) return next();
  return res.redirect('/mfa');
}

router.post('/mfa/verify', requireLogin, (req, res) => {
  const valid = authenticator.verify({ token: String(req.body.code), secret: req.user.totpSecret });
  if (!valid) return res.status(401).json({ error: 'Invalid code' });
  const payload = Buffer.from(JSON.stringify({ userId: req.user.id, exp: Date.now() + 15 * 60_000 })).toString('base64url');
  res.cookie('mfa', `${payload}.${sign(payload)}`, { httpOnly: true, secure: true, sameSite: 'strict' });
  res.json({ ok: true });
});

router.post('/billing/payout-account', requireLogin, requireMfa, async (req, res) => {
  await payouts.updateAccount(req.user.id, { iban: req.body.iban, holder: req.body.holder });
  res.json({ updated: true });
});

module.exports = router;
