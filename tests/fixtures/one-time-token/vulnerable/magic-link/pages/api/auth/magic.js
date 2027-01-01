
const { findLoginToken, markUsed } = require('../../../lib/tokens');
const { createSession } = require('../../../lib/session');

module.exports = async function handler(req, res) {
  const token = String(req.query.token || '');
  const record = await findLoginToken(token);

  if (!record || record.used_at || new Date(record.expires_at) < new Date()) {
    return res.status(400).send('This link is invalid or has expired.');
  }

  await markUsed(record.id);
  await createSession(res, record.user_id);
  res.redirect(302, '/dashboard');
};
