const express = require('express');
const { prefs } = require('./store');

const FORBIDDEN = ['__proto__', 'constructor', 'prototype'];

function setByPath(obj, path, value) {
  const parts = path.split('.');
  if (parts.some((p) => FORBIDDEN.includes(p))) {
    throw new Error('invalid path');
  }
  let cursor = obj;
  for (let i = 0; i < parts.length - 1; i++) {
    const part = parts[i];
    if (!Object.prototype.hasOwnProperty.call(cursor, part) || typeof cursor[part] !== 'object') cursor[part] = {};
    cursor = cursor[part];
  }
  cursor[parts[parts.length - 1]] = value;
  return obj;
}

const router = express.Router();

router.patch('/preferences', async (req, res) => {
  if (!req.user) return res.sendStatus(401);
  const current = await prefs.get(req.user.id);
  try {
    setByPath(current, String(req.body.path), req.body.value);
  } catch {
    return res.status(400).json({ error: 'invalid path' });
  }
  await prefs.put(req.user.id, current);
  res.json(current);
});

module.exports = router;
