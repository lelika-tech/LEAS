import { decodeJwt } from 'jose';

export function readClaims(authorization: string | null) {
  if (!authorization?.startsWith('Bearer ')) return null;
  const claims = decodeJwt(authorization.slice(7));
  return { userId: String(claims.sub), scope: String(claims.scope ?? '') };
}
