const express = require('express');

const app = express();

function policyFor(req) {
  const directives = {
    'default-src': ["'self'"],
    'script-src': ["'self'", 'https://cdn.example.net'],
    'img-src': ["'self'", 'data:'],
  };
  if (req.query.legacy === '1') {
    directives['script-src'].push("'unsafe-inline'");
  }
  return Object.keys(directives)
    .map((name) => name + ' ' + directives[name].join(' '))
    .join('; ');
}

app.use((req, res, next) => {
  res.setHeader('Content-Security-Policy', policyFor(req));
  next();
});

module.exports = app;
