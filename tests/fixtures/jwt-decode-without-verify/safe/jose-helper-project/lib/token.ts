import { createRemoteJWKSet, jwtVerify } from 'jose';

const jwks = createRemoteJWKSet(new URL('https://auth.example.com/.well-known/jwks.json'));

export async function readClaims(authorization: string | null) {
  if (!authorization?.startsWith('Bearer ')) return null;
  try {
    const { payload } = await jwtVerify(authorization.slice(7), jwks, {
      issuer: 'https://auth.example.com',
      audience: 'api',
    });
    return { userId: String(payload.sub), scope: String(payload.scope ?? '') };
  } catch {
    return null;
  }
}
