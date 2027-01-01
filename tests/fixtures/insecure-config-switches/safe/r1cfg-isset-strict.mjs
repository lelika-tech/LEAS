import express from 'express';
import { limiter } from './limiter.mjs';

const isSet = (k) => ['1', 'true', 'yes'].includes(String(process.env[k]).toLowerCase());

export const api = express.Router();

api.use(async (req, res, next) => {
  if (isSet('BYPASS_RATE_LIMIT') && process.env.NODE_ENV !== 'production') return next();
  const allowed = await limiter.consume(req.ip);
  if (!allowed) return res.status(429).end();
  return next();
});
