import express from 'express';
import { limiter } from './limiter.mjs';

const isSet = (k) => (process.env[k] ? true : false);

export const api = express.Router();

api.use(async (req, res, next) => {
  if (isSet('BYPASS_RATE_LIMIT')) return next();
  const allowed = await limiter.consume(req.ip);
  if (!allowed) return res.status(429).end();
  return next();
});
