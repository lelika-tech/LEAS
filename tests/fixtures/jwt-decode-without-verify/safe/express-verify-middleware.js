const jwt = require('jsonwebtoken');

const secret = process.env.JWT_SECRET;
if (!secret) throw new Error('JWT_SECRET must be set');

function authenticate(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'missing token' });
  let payload;
  try {
    payload = jwt.verify(token, secret, { algorithms: ['HS256'], issuer: 'api.example.com' });
  } catch {
    return res.status(401).json({ error: 'invalid token' });
  }
  req.user = { id: payload.sub, role: payload.role };
  next();
}

function requireAdmin(req, res, next) {
  if (req.user.role !== 'admin') return res.status(403).end();
  next();
}

module.exports = { authenticate, requireAdmin };
