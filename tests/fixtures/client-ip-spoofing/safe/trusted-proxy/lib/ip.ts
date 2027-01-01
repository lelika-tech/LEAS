
import type { IncomingMessage } from 'http';

const TRUSTED_PROXIES = new Set(
  (process.env.TRUSTED_PROXY_IPS ?? '')
    .split(',')
    .map((entry) => entry.trim())
    .filter(Boolean),
);

export function clientIp(req: IncomingMessage): string {
  const peer = req.socket.remoteAddress ?? '';
  if (!TRUSTED_PROXIES.has(peer)) return peer;

  const hops = String(req.headers['x-forwarded-for'] ?? '')
    .split(',')
    .map((hop) => hop.trim())
    .filter(Boolean);
  for (let i = hops.length - 1; i >= 0; i -= 1) {
    if (!TRUSTED_PROXIES.has(hops[i])) return hops[i];
  }
  return peer;
}
