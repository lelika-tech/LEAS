
import Redis from 'ioredis';

const redis = new Redis(process.env.REDIS_URL as string);

export async function hit(key: string, limit: number, windowSeconds: number): Promise<boolean> {
  const count = await redis.incr(`rl:${key}`);
  if (count === 1) await redis.expire(`rl:${key}`, windowSeconds);
  return count <= limit;
}
