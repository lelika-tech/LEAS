
const express = require('express');
const admin = require('firebase-admin');
const db = require('../db');

const router = express.Router();

router.post('/auth/firebase', async (req, res, next) => {
  let decoded;
  try {
    decoded = await admin.auth().verifyIdToken(req.body.idToken, true);
  } catch (err) {
    return res.status(401).json({ error: 'Authentication failed' });
  }
  if (!decoded.email_verified) {
    return res.status(403).json({ error: 'Email address must be verified' });
  }
  let user = await db.users.findOne({ email: decoded.email });
  if (user) {
    await db.users.updateOne({ id: user.id }, { $set: { firebaseUid: decoded.uid } });
  } else {
    user = await db.users.insertOne({ email: decoded.email, firebaseUid: decoded.uid });
  }
  req.session.regenerate((err) => {
    if (err) return next(err);
    req.session.userId = user.id;
    res.json({ ok: true });
  });
});

module.exports = router;
