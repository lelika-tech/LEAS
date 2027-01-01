const express = require('express');
const { searchOrders } = require('../services/orders');

const router = express.Router();

router.get('/orders/search', async (req, res) => {
  if (!req.user) return res.sendStatus(401);
  const rows = await searchOrders(req.user.id, String(req.query.q || ''), Number(req.query.limit) || 20);
  res.json({ rows });
});

module.exports = router;
