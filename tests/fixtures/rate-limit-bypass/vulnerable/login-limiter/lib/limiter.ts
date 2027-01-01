
import { redis } from './redis';

const MAX_FAILURES = 5;

export async function isLocked(key: string): Promise<boolean> {
  const failures = Number(await redis.get(`auth:fail:${key}`)) || 0;
  return failures >= MAX_FAILURES;
}

export async function clearFailures(key: string): Promise<void> {
  await redis.del(`auth:fail:${key}`);
}
