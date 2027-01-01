import { redis } from './redis';

const WINDOW_SECONDS = 15 * 60;

export async function isLocked(email: string): Promise<boolean> {
  const value = await redis.get(`login:fail:${email.toLowerCase()}`);
  return Number(value ?? 0) >= 5;
}

export async function recordAttempt(email: string): Promise<void> {
  const key = `login:fail:${email.toLowerCase()}`;
  const count = await redis.incr(key);
  if (count === 1) await redis.expire(key, WINDOW_SECONDS);
}
