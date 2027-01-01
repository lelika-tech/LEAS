import { decodeJwt, jwtVerify } from 'jose';

const secret = process.env.API_JWT_SECRET;

export async function principalFrom(token) {
  if (secret) {
    const { payload } = await jwtVerify(token, new TextEncoder().encode(secret));
    return { id: payload.sub, role: payload.role };
  }
  const decoded = decodeJwt(token);
  return { id: decoded.sub, role: decoded.role };
}
