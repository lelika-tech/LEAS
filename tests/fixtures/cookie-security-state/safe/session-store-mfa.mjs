
import express from 'express';
import session from 'express-session';
import RedisStore from 'connect-redis';
import { authenticator } from 'otplib';
import { redisClient } from './redis.mjs';
import { requireLogin } from './auth.mjs';

const sessionSecret = process.env.SESSION_SECRET;
if (!sessionSecret) throw new Error('SESSION_SECRET is required');

export const app = express();
app.use(express.json());
app.use(
  session({
    store: new RedisStore({ client: redisClient }),
    secret: sessionSecret,
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, secure: true, sameSite: 'strict' },
  }),
);

const requireMfa = (req, res, next) =>
  req.session.mfaVerifiedAt && Date.now() - req.session.mfaVerifiedAt < 15 * 60_000 ? next() : res.redirect('/mfa');

app.post('/mfa/verify', requireLogin, (req, res) => {
  if (!authenticator.verify({ token: String(req.body.code), secret: req.user.totpSecret })) {
    return res.status(401).json({ error: 'Invalid code' });
  }
  req.session.mfaVerifiedAt = Date.now();
  res.json({ ok: true });
});

app.post('/billing/payout-account', requireLogin, requireMfa, (req, res) => res.json({ updated: true }));
