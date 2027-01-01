
import { randomBytes, randomInt, timingSafeEqual } from 'crypto';
import { redis } from '@/lib/redis';

const TTL_SECONDS = 300;

export async function createChallenge(phone: string) {
  const id = randomBytes(32).toString('base64url');
  const code = String(randomInt(0, 1_000_000)).padStart(6, '0');
  await redis.set(`otp:${id}`, JSON.stringify({ phone, code }), 'EX', TTL_SECONDS);
  return { id, code };
}

export async function consumeChallenge(id: string, submitted: string): Promise<string | null> {
  const raw = await redis.getdel(`otp:${id}`);
  if (!raw) return null;
  const { phone, code } = JSON.parse(raw) as { phone: string; code: string };
  const expected = Buffer.from(code);
  const actual = Buffer.from(submitted);
  if (expected.length !== actual.length || !timingSafeEqual(expected, actual)) return null;
  return phone;
}
