const { verifySession } = require('./session');

function isPublicRoute(url) {
  return new RegExp('/(health|docs)').test(url);
}

module.exports = function requireSession(req, res, next) {
  if (isPublicRoute(req.path)) return next();
  if (!verifySession(req.get('authorization'))) {
    return res.status(401).json({ error: 'unauthorized' });
  }
  return next();
};
