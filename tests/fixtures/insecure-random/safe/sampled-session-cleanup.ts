import type { Redis } from 'ioredis';

const CLEANUP_PROBABILITY = 0.01;

export async function touchSession(redis: Redis, sessionId: string, ttlSeconds: number): Promise<void> {
  await redis.expire(`sess:${sessionId}`, ttlSeconds);
  if (Math.random() < CLEANUP_PROBABILITY) {
    await purgeExpiredSessionIndex(redis);
  }
}

async function purgeExpiredSessionIndex(redis: Redis): Promise<void> {
  await redis.zremrangebyscore('sess:index', 0, Date.now());
}
