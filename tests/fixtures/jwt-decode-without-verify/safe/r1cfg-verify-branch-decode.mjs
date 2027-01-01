import { decodeJwt, jwtVerify } from 'jose';

const secret = new TextEncoder().encode(process.env.API_JWT_SECRET);

export async function principalFrom(token) {
  try {
    await jwtVerify(token, secret, { algorithms: ['HS256'] });
    const decoded = decodeJwt(token);
    return { id: decoded.sub, role: decoded.role };
  } catch {
    return null;
  }
}
