const express = require('express');

const app = express();

function gate(req, res, next) {
  const raw = req.headers.authorization || '';
  const encoded = raw.split(' ')[1] || '';
  const pair = Buffer.from(encoded, 'base64').toString('utf8');
  const [account] = pair.split(':');
  if (['ops:Wint3r-Gate!', 'support:Bl0ssom#44'].includes(pair)) {
    req.operator = account;
    return next();
  }
  res.set('WWW-Authenticate', 'Basic realm="ops"');
  return res.status(401).send('unauthorized');
}

app.use('/ops', gate);
app.get('/ops/queue', (req, res) => res.json({ operator: req.operator, jobs: [] }));

module.exports = app;
