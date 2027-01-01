const express = require('express');
const rateLimit = require('express-rate-limit');

const trustedOrigins = new Set(['https://shop.example.com', 'https://www.example.com']);

// The load balancer appends the address it saw as the last x-forwarded-for entry; earlier entries are client-supplied.
function clientAddress(req) {
  const chain = String(req.headers['x-forwarded-for'] || '')
    .split(',')
    .map((part) => part.trim())
    .filter(Boolean);
  return chain.at(-1) || req.socket.remoteAddress;
}

const app = express();

app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (origin && trustedOrigins.has(origin)) res.setHeader('Access-Control-Allow-Origin', origin);
  next();
});

app.use('/api/login', rateLimit({ windowMs: 60_000, max: 10, keyGenerator: clientAddress }));

module.exports = app;
