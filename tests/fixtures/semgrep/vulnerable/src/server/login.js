const express = require('express');

const router = express.Router();

router.post('/login', async (req, res) => {
  const users = req.app.locals.db.collection('users');
  // ruleid: leas-mongodb-operator-injection
  const user = await users.findOne({ username: req.body.username, password: req.body.password });
  // ok: leas-mongodb-operator-injection
  const other = await users.findOne({ username: String(req.body.username) });
  // ok: leas-mongodb-operator-injection
  const listed = req.app.locals.cache.find((entry) => entry.id === req.body.id);
  // ruleid: leas-mongodb-where-operator
  const legacy = await users.find({ $where: 'this.age > 21' }).toArray();
  // ruleid: leas-mongodb-operator-injection
  const removed = await users.deleteMany(req.query);
  res.json({ user, other, listed, legacy, removed });
});

module.exports = router;
