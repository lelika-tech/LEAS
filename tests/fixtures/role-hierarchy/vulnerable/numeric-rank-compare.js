const RANK = { viewer: 1, editor: 2, admin: 3 };

function requireRole(minimum) {
  return (req, res, next) => {
    const current = req.user && req.user.role;
    if (!current || RANK[current] === undefined) {
      return res.status(401).json({ error: 'unauthenticated' });
    }
    if (RANK[current] <= RANK[minimum]) {
      return next();
    }
    return res.status(403).json({ error: 'forbidden' });
  };
}

module.exports = { requireRole, RANK };
