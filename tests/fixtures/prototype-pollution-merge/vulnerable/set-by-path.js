const express = require('express');
const { prefs } = require('./store');

function setByPath(obj, path, value) {
  const parts = path.split('.');
  let cursor = obj;
  for (let i = 0; i < parts.length - 1; i++) {
    const part = parts[i];
    if (typeof cursor[part] !== 'object' || cursor[part] === null) cursor[part] = {};
    cursor = cursor[part];
  }
  cursor[parts[parts.length - 1]] = value;
  return obj;
}

const router = express.Router();

router.patch('/preferences', async (req, res) => {
  if (!req.user) return res.sendStatus(401);
  const current = await prefs.get(req.user.id);
  setByPath(current, String(req.body.path), req.body.value);
  await prefs.put(req.user.id, current);
  res.json(current);
});

module.exports = router;
