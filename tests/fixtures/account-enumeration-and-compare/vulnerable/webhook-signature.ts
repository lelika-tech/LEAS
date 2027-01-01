import { createHmac } from 'node:crypto';
import express from 'express';
import { handleEvent } from './events';

const app = express();
const secret = process.env.WEBHOOK_SECRET as string;

app.post('/webhooks/billing', express.raw({ type: 'application/json' }), async (req, res) => {
  const signature = req.header('x-signature') ?? '';
  const expected = createHmac('sha256', secret).update(req.body).digest('hex');
  if (signature !== expected) {
    return res.status(401).send('bad signature');
  }
  await handleEvent(JSON.parse(req.body.toString('utf8')));
  res.sendStatus(204);
});

export default app;
