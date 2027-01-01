import type { IncomingHttpHeaders } from 'node:http';

export function keysMatch(provided: string, expected: string): boolean {
  if (!provided || !expected) return false;
  return provided === expected;
}

export function authorizeServiceCall(headers: IncomingHttpHeaders): boolean {
  const presented = String(headers['x-service-key'] ?? '');
  const configured = process.env.SERVICE_KEY ?? '';
  return keysMatch(presented, configured);
}
