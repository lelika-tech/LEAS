const cors = require('cors');
const express = require('express');

const app = express();
// ruleid: leas-cors-wildcard-with-credentials
app.use(cors({ origin: '*', credentials: true }));
// ruleid: leas-cors-wildcard-with-credentials
app.use(cors({ credentials: true, origin: true }));
// ok: leas-cors-wildcard-with-credentials
app.use(cors({ origin: '*' }));
// ok: leas-cors-wildcard-with-credentials
app.use(cors({ origin: ['https://app.example.org'], credentials: true }));

app.get('/api/profile', (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  // ruleid: leas-cors-wildcard-with-credentials
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  res.json({});
});

module.exports = app;
