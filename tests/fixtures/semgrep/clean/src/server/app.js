const cors = require('cors');
const express = require('express');
const session = require('express-session');

const app = express();
app.use(cors({ origin: ['https://app.example.org'], credentials: true }));
app.use(session({ secret: process.env.SESSION_SECRET, cookie: { secure: true, httpOnly: true, sameSite: 'lax' } }));

app.post('/login', async (req, res) => {
  const users = req.app.locals.db.collection('users');
  const user = await users.findOne({ username: String(req.body.username) });
  res.cookie('sid', String(user && user._id), { httpOnly: true, secure: true });
  res.json({ ok: Boolean(user) });
});

module.exports = app;
