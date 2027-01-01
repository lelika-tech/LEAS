const express = require('express');
const { requireUser } = require('../middleware/auth');
const Order = require('../models/order');

const router = express.Router();

router.get('/me/orders', requireUser, async (req, res) => {
  const orders = await Order.find({ customerId: req.user.id }).sort({ createdAt: -1 }).limit(20);
  res.set('Cache-Control', 'public, max-age=60');
  res.json(orders);
});

module.exports = router;
