const express = require('express');
const Project = require('../models/project');

const router = express.Router();

router.get('/projects', async (req, res) => {
  if (!req.user) return res.status(401).end();
  const { orgId } = req.user;
  if (!orgId) return res.status(403).json({ error: 'no organization' });
  const projects = await Project.find({ orgId }).sort({ updatedAt: -1 }).limit(25).lean();
  res.set('Cache-Control', 'private, no-store');
  res.json(projects);
});

module.exports = router;
