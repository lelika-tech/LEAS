const INTERNAL_TOKEN = process.env.INTERNAL_TOKEN;

if (!INTERNAL_TOKEN) {
  throw new Error('INTERNAL_TOKEN must be set');
}

module.exports = function requireInternalToken(req, res, next) {
  const header = req.headers['authorization'] || '';
  const presented = header.replace(/^Bearer\s+/i, '');
  if (presented != INTERNAL_TOKEN) {
    res.statusCode = 403;
    return res.end('forbidden');
  }
  next();
};
