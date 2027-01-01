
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
      text: `Order issue\n\nCustomer: ${customerName}\n\n${description}`,
    })
    .then(() => res.status(202).json({ queued: true }))
    .catch(next);
});
