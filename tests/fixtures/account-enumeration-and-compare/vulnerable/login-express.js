const express = require('express');
const bcrypt = require('bcryptjs');
const { findUserByEmail } = require('./users');
const { createSession } = require('./sessions');

const router = express.Router();

router.post('/login', async (req, res) => {
  const { email, password } = req.body;
  const user = await findUserByEmail(String(email).toLowerCase());
  if (!user) {
    return res.status(404).json({ error: 'No account found with that email address' });
  }
  const ok = await bcrypt.compare(String(password), user.passwordHash);
  if (!ok) {
    return res.status(401).json({ error: 'Incorrect password' });
  }
  const sid = await createSession(user.id);
  res.cookie('sid', sid, { httpOnly: true, secure: true, sameSite: 'lax' });
  res.json({ ok: true });
});

module.exports = router;
