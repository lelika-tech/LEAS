const PARENT = {
  superadmin: 'admin',
  admin: 'support',
  support: null,
};

function grants(role, required) {
  let cursor = role;
  while (cursor) {
    if (cursor === required) return true;
    cursor = PARENT[cursor];
  }
  return false;
}

export function allow(required) {
  return function roleGate(req, res, next) {
    const { role } = req.user ?? {};
    if (role && grants(role, required)) return next();
    res.status(403).send('Forbidden');
  };
}
