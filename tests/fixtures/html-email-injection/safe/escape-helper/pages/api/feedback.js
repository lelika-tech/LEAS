
const { escapeHtml } = require('../../lib/escape');
const { sendHtml } = require('../../lib/mailer');

module.exports = async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).end();

  const { name, rating, comment } = req.body;
  const safeName = escapeHtml(name);
  const safeComment = escapeHtml(comment);

  await sendHtml(
    'product@example.com',
    'New feedback received',
    `<p><b>${safeName}</b> rated us ${Number(rating)}/5</p><div>${safeComment}</div>`,
  );
  res.status(202).json({ received: true });
};
