import { createHmac, timingSafeEqual } from 'node:crypto';
import express from 'express';
import { handleEvent } from './events';

const app = express();
const secret = process.env.WEBHOOK_SECRET;
if (!secret) throw new Error('WEBHOOK_SECRET must be set');

app.post('/webhooks/billing', express.raw({ type: 'application/json' }), async (req, res) => {
  const signature = Buffer.from(req.header('x-signature') ?? '', 'hex');
  const expected = createHmac('sha256', secret).update(req.body).digest();
  if (signature.length !== expected.length || !timingSafeEqual(signature, expected)) {
    return res.status(401).send('bad signature');
  }
  await handleEvent(JSON.parse(req.body.toString('utf8')));
  res.sendStatus(204);
});

export default app;
