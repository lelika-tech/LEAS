const express = require('express');
const { users } = require('../db');
const mailer = require('../mailer');
const oauth = require('../oauth-client');

const router = express.Router();

router.post('/password/forgot', async (req, res) => {
  const account = await users.findByEmail(String(req.body.email || '').toLowerCase());
  if (account) {
    const link = await oauth.createPasswordResetLink(account.id);
    await fetch(process.env.NOTIFY_URL, { method: 'POST', body: JSON.stringify({ to: account.email, link }) });
  }
  res.status(202).json({ ok: true });
});

module.exports = router;
