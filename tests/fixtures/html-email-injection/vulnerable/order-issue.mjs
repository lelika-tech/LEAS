
import express from 'express';
import nodemailer from 'nodemailer';

const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: 587,
  auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASSWORD },
});

export const supportRouter = express.Router();

supportRouter.post('/support/order-issue', (req, res, next) => {
  const { orderId, customerName, description } = req.body;
  transporter
    .sendMail({
      from: 'Support <support@example.com>',
      to: 'orders@example.com',
      subject: `Order issue #${Number(orderId)}`,
      html: '<h3>Order issue</h3><p>Customer: ' + customerName + '</p><pre>' + description + '</pre>',
    })
    .then(() => res.status(202).json({ queued: true }))
    .catch(next);
});
