const express = require('express');
const crypto = require('crypto');

const app = express();

function policyFor(req, nonce) {
  const directives = {
    'default-src': ["'self'"],
    'script-src': ["'self'", `'nonce-${nonce}'`],
    'style-src': ["'self'"],
  };
  if (req.query.legacy === '1') {
    directives['style-src'].push("'unsafe-inline'");
  }
  return Object.keys(directives)
    .map((name) => name + ' ' + directives[name].join(' '))
    .join('; ');
}

app.use((req, res, next) => {
  res.locals.nonce = crypto.randomBytes(16).toString('base64');
  res.setHeader('Content-Security-Policy', policyFor(req, res.locals.nonce));
  next();
});

module.exports = app;
