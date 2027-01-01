import { createHash, timingSafeEqual } from 'node:crypto';

const digest = (value: string) => createHash('sha256').update(value).digest();

export function isValidApiKey(provided: string | null): boolean {
  const configured = process.env.SERVICE_API_KEY;
  if (!configured || !provided) return false;
  return timingSafeEqual(digest(provided), digest(configured));
}
