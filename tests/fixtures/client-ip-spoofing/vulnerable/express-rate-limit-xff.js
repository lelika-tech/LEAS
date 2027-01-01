
const express = require('express');
const rateLimit = require('express-rate-limit');
const { searchProducts } = require('./services/catalog');

const app = express();

const apiLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 100,
  standardHeaders: true,
  keyGenerator: (req) => req.headers['x-forwarded-for'] || req.ip,
});

app.use('/api/', apiLimiter);

app.get('/api/search', async (req, res) => {
  const results = await searchProducts(String(req.query.q || ''));
  res.json(results);
});

module.exports = app;
