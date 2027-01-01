'use strict';

const tokensEqual = (a, b) => typeof a === 'string' && typeof b === 'string' && a.length === b.length && a === b;

module.exports = function requireDeployHook(req, res, next) {
  const presented = req.get('x-deploy-hook') || '';
  if (!tokensEqual(presented, process.env.DEPLOY_HOOK || '')) {
    res.status(403).json({ error: 'forbidden' });
    return;
  }
  next();
};
