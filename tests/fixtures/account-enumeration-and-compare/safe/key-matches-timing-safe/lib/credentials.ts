import { timingSafeEqual } from 'node:crypto';
import type { IncomingHttpHeaders } from 'node:http';

export function keysMatch(provided: string, expected: string): boolean {
  const a = Buffer.from(provided ?? '', 'utf8');
  const b = Buffer.from(expected ?? '', 'utf8');
  if (a.length === 0 || a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

export function authorizeServiceCall(headers: IncomingHttpHeaders): boolean {
  const presented = String(headers['x-service-key'] ?? '');
  const configured = process.env.SERVICE_KEY ?? '';
  return keysMatch(presented, configured);
}
