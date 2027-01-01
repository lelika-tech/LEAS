
const sgMail = require('@sendgrid/mail');

sgMail.setApiKey(process.env.SENDGRID_API_KEY);

function sendHtml(to, subject, html) {
  return sgMail.send({ to, from: 'feedback@example.com', subject, html });
}

module.exports = { sendHtml };
