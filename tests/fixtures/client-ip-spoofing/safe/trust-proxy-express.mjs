
import express from 'express';

const bannedIps = new Set(
  (process.env.BANNED_IPS ?? '')
    .split(',')
    .map((entry) => entry.trim())
    .filter(Boolean),
);

export const app = express();
app.set('trust proxy', ['loopback', '10.0.0.0/8']);

app.use((req, res, next) => {
  const { ip } = req;
  if (bannedIps.has(ip)) {
    return res.status(403).send('Forbidden');
  }
  res.locals.clientIp = ip;
  next();
});

app.get('/health', (req, res) => res.json({ status: 'ok' }));
