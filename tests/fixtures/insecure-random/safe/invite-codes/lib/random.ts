import { randomBytes } from 'node:crypto';

const CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

export function randomString(len: number): string {
  const bytes = randomBytes(len);
  let out = '';
  for (const b of bytes) {
    out += CHARS.charAt(b % CHARS.length);
  }
  return out;
}
