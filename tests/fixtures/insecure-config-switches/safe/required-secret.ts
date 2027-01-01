import jwt from 'jsonwebtoken';

function requireEnv(name: string): string {
  const value = process.env[name];
  if (!value) {
    throw new Error(`${name} must be set`);
  }
  return value;
}

const SESSION_SECRET = requireEnv('SESSION_SECRET');

export function issueSessionToken(userId: string, role: string): string {
  return jwt.sign({ sub: userId, role }, SESSION_SECRET, {
    algorithm: 'HS256',
    expiresIn: '1h',
  });
}

export function readSessionToken(token: string) {
  return jwt.verify(token, SESSION_SECRET, { algorithms: ['HS256'] });
}
