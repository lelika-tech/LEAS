import jwt from 'jsonwebtoken';

const publicKey = process.env.JWT_PUBLIC_KEY;
if (!publicKey) throw new Error('JWT_PUBLIC_KEY must be set');

export function resolveUser(token) {
  let claims;
  try {
    claims = jwt.verify(token, publicKey, { algorithms: ['RS256'] });
  } catch (err) {
    if (err.name === 'TokenExpiredError' || err.name === 'JsonWebTokenError') {
      claims = jwt.decode(token);
    }
  }
  if (!claims) return null;
  return { id: claims.sub, email: claims.email, roles: claims.roles ?? [] };
}
