const crypto = require('node:crypto');
const express = require('express');

const app = express();

function same(a, b) {
  const left = crypto.createHash('sha256').update(a).digest();
  const right = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(left, right);
}

function gate(req, res, next) {
  const expectedUser = process.env.OPS_BASIC_USER;
  const expectedPass = process.env.OPS_BASIC_PASS;
  if (!expectedUser || !expectedPass) return res.status(503).send('not configured');
  const raw = req.headers.authorization || '';
  const encoded = raw.split(' ')[1] || '';
  const pair = Buffer.from(encoded, 'base64').toString('utf8');
  const idx = pair.indexOf(':');
  const account = pair.slice(0, idx);
  const phrase = pair.slice(idx + 1);
  if (idx > 0 && same(account, expectedUser) && same(phrase, expectedPass)) {
    return next();
  }
  res.set('WWW-Authenticate', 'Basic realm="ops"');
  return res.status(401).send('unauthorized');
}

app.use('/ops', gate);

module.exports = app;
