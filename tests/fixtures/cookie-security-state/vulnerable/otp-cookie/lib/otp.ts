
import { randomInt, timingSafeEqual } from 'crypto';

export type OtpState = { phone: string; code: string; exp: number };

export function generateCode(): string {
  return String(randomInt(0, 1_000_000)).padStart(6, '0');
}

export function encodeState(state: OtpState): string {
  return Buffer.from(JSON.stringify(state)).toString('base64');
}

export function decodeState(raw: string): OtpState {
  return JSON.parse(Buffer.from(raw, 'base64').toString('utf8'));
}

export function codesMatch(a: string, b: string): boolean {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}
