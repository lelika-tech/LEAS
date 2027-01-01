'use strict';
const express = require('express');
const { getIdentityOrVerify } = require('../lib/identity');
const db = require('../lib/db');

const router = express.Router();

router.put('/profile', async (req, res) => {
  const sessionKey = req.cookies.sid || '';
  const principal = await getIdentityOrVerify(sessionKey);
  if (!principal) return res.status(401).json({ error: 'unauthenticated' });
  const profile = await db.users.update({
    where: { id: principal.userId },
    data: { displayName: String(req.body.displayName || '').slice(0, 64) },
  });
  res.json({ id: profile.id, displayName: profile.displayName });
});

module.exports = router;