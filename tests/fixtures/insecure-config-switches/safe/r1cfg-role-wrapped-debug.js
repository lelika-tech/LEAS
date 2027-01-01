const express = require('express');
const { withRole } = require('./auth/with-role');
const { rebuildIndex } = require('./search');

const router = express.Router();

router.post('/debug/reindex', withRole({ roles: ['admin'] }), async (req, res) => {
  const count = await rebuildIndex();
  res.json({ count });
});

module.exports = router;
