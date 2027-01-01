
import { redis } from './redis';

const MAX_FAILURES = 5;
const WINDOW_SECONDS = 15 * 60;

export async function isLocked(key: string): Promise<boolean> {
  const failures = Number(await redis.get(`auth:fail:${key}`)) || 0;
  return failures >= MAX_FAILURES;
}

export async function recordFailure(key: string): Promise<void> {
  const count = await redis.incr(`auth:fail:${key}`);
  if (count === 1) await redis.expire(`auth:fail:${key}`, WINDOW_SECONDS);
}

export async function clearFailures(key: string): Promise<void> {
  await redis.del(`auth:fail:${key}`);
}
