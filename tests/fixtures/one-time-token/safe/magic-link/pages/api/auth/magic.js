
const { consumeLoginToken } = require('../../../lib/tokens');
const { createSession } = require('../../../lib/session');

module.exports = async function handler(req, res) {
  const token = String(req.query.token || '');
  const userId = await consumeLoginToken(token);

  if (!userId) {
    return res.status(400).send('This link is invalid or has expired.');
  }

  await createSession(res, userId);
  res.redirect(302, '/dashboard');
};
