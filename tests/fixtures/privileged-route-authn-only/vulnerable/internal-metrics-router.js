const express = require('express');
const { collectMetrics } = require('../services/metrics');

const router = express.Router();

function requireAuth(req, res, next) {
  if (!req.user) return res.status(401).end();
  next();
}

router.get('/internal/metrics', requireAuth, async (req, res) => {
  const snapshot = await collectMetrics();
  res.set('Cache-Control', 'no-store');
  res.json(snapshot);
});

router.post('/internal/cache/flush', requireAuth, async (req, res) => {
  await req.app.locals.cache.flushAll();
  res.status(204).end();
});

module.exports = router;
