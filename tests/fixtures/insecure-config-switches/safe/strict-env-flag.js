const express = require('express');
const { verifySession } = require('./session');

const app = express();
const passwordLoginEnabled = process.env.ENABLE_PASSWORD_LOGIN === 'true';

app.use(async (req, res, next) => {
  const user = await verifySession(req);
  if (!user) return res.status(401).json({ error: 'unauthenticated' });
  req.user = user;
  next();
});

app.get('/api/login-options', (req, res) => {
  res.set('Cache-Control', 'private, no-store');
  res.json({ password: passwordLoginEnabled, sso: true });
});

module.exports = app;
