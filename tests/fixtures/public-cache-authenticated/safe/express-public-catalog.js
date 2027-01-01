const express = require('express');
const Product = require('../models/product');

const router = express.Router();

router.get('/catalog/featured', async (req, res) => {
  const products = await Product.find({ featured: true, published: true })
    .select('name slug price imageUrl')
    .limit(12)
    .lean();
  res.set('Cache-Control', 'public, max-age=60');
  res.json(products);
});

module.exports = router;
