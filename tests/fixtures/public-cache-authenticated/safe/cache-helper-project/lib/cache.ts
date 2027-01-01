import type { ServerResponse } from 'node:http';

export function withCache(res: ServerResponse, seconds: number, personalized: boolean): void {
  res.setHeader(
    'Cache-Control',
    personalized ? 'private, no-store' : `public, max-age=${seconds}, s-maxage=${seconds}`,
  );
}
