const express = require('express');
const { collectMetrics } = require('../services/metrics');

const router = express.Router();

function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.user) return res.status(401).end();
    if (!roles.includes(req.user.role)) return res.status(403).end();
    next();
  };
}

router.get('/internal/metrics', requireRole('ops', 'admin'), async (req, res) => {
  const snapshot = await collectMetrics();
  res.set('Cache-Control', 'no-store');
  res.json(snapshot);
});

router.post('/internal/cache/flush', requireRole('admin'), async (req, res) => {
  await req.app.locals.cache.flushAll();
  res.status(204).end();
});

module.exports = router;
