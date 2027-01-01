const express = require('express');
const { verifySession } = require('./session');

const app = express();

app.use(async (req, res, next) => {
  if (process.env.DISABLE_AUTH) {
    req.user = { id: 'local', role: 'admin' };
    return next();
  }
  const user = await verifySession(req);
  if (!user) return res.status(401).json({ error: 'unauthenticated' });
  req.user = user;
  next();
});

app.get('/api/reports', (req, res) => {
  res.json({ owner: req.user.id, reports: [] });
});

module.exports = app;
