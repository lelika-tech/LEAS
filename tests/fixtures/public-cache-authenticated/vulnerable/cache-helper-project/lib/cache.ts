import type { ServerResponse } from 'node:http';

export function withCache(res: ServerResponse, seconds: number): void {
  res.setHeader('Cache-Control', `public, max-age=${seconds}, s-maxage=${seconds}`);
}
