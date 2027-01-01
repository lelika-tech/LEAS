const { Invoice } = require('../models');
const { getSessionUser } = require('../session');

module.exports = async function invoices(req, res) {
  const user = await getSessionUser(req);
  if (!user) return res.status(401).json({ error: 'unauthenticated' });
  if (user.role !== 'admin' && !user.accountId) {
    return res.status(403).json({ error: 'no account' });
  }
  const rows = await Invoice.find(user.accountId ? { accountId: user.accountId } : {}).limit(50);
  return res.json(rows);
};
