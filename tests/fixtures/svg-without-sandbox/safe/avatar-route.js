const express = require('express');
const { avatars } = require('./storage');

const router = express.Router();

router.get('/avatars/:userId.svg', async (req, res) => {
  const svg = await avatars.getSvg(req.params.userId);
  if (!svg) return res.sendStatus(404);
  res.set('Content-Security-Policy', "default-src 'none'; style-src 'self'; sandbox");
  res.set('X-Content-Type-Options', 'nosniff');
  res.type('image/svg+xml');
  res.send(svg);
});

module.exports = router;
