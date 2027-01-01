const express = require('express');
const config = require('../config');
const { importProducts } = require('../services/catalog');

const router = express.Router();

function canWriteCatalog(req, res, next) {
  if (!config.features.bulkImport) return res.status(404).end();
  if (!req.user) return res.status(401).end();
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'forbidden' });
  return next();
}

router.post('/catalog/import', express.json({ limit: '1mb' }), canWriteCatalog, async (req, res) => {
  const result = await importProducts(req.body.items);
  res.status(201).json(result);
});

module.exports = router;
