import { logger } from '../lib/logger';

type RefreshEvent = {
  refreshToken: string;
  meta: { kid: string; sub: string; exp: number; issuer: string };
  ip: string;
};

// Background job: flags refresh tokens that were used from unusual locations.
export async function inspectRefresh(event: RefreshEvent) {
  const { refreshToken, meta, ip } = event;
  if (ip.startsWith('10.')) return;
  logger.warn('suspicious token activity', {
    kid: meta.kid,
    sub: meta.sub,
    exp: meta.exp,
    issuer: meta.issuer,
    tokenType: typeof refreshToken,
    tokenLength: refreshToken.length,
    rotated: refreshToken !== undefined,
    ip,
  });
}
