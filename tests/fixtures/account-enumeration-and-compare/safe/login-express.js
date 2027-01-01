const crypto = require('crypto');
const express = require('express');
const bcrypt = require('bcryptjs');
const { findUserByEmail } = require('./users');
const { createSession } = require('./sessions');

const router = express.Router();
const DUMMY_HASH = bcrypt.hashSync(crypto.randomBytes(16).toString('hex'), 12);
const GENERIC = { error: 'Invalid email or password' };

router.post('/login', async (req, res) => {
  const { email, password } = req.body;
  const user = await findUserByEmail(String(email).toLowerCase());
  const ok = await bcrypt.compare(String(password), user ? user.passwordHash : DUMMY_HASH);
  if (!user || !ok) {
    return res.status(401).json(GENERIC);
  }
  const sid = await createSession(user.id);
  res.cookie('sid', sid, { httpOnly: true, secure: true, sameSite: 'lax' });
  res.json({ ok: true });
});

module.exports = router;
