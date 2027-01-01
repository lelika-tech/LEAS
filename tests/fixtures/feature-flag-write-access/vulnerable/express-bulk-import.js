const express = require('express');
const config = require('../config');
const { importProducts } = require('../services/catalog');

const router = express.Router();

function canWriteCatalog(req, res, next) {
  if (config.features.bulkImport) return next();
  if (req.user && req.user.role === 'admin') return next();
  return res.status(403).json({ error: 'forbidden' });
}

router.post('/catalog/import', express.json({ limit: '1mb' }), canWriteCatalog, async (req, res) => {
  const result = await importProducts(req.body.items);
  res.status(201).json(result);
});

module.exports = router;
