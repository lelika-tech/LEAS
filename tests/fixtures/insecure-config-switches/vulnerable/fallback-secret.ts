import jwt from 'jsonwebtoken';

const SESSION_SECRET = process.env.SESSION_SECRET ?? 'local-dev-secret-placeholder';

export function issueSessionToken(userId: string, role: string): string {
  return jwt.sign({ sub: userId, role }, SESSION_SECRET, {
    algorithm: 'HS256',
    expiresIn: '1h',
  });
}

export function readSessionToken(token: string) {
  return jwt.verify(token, SESSION_SECRET, { algorithms: ['HS256'] });
}
