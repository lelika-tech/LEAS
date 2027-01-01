import { cookies } from 'next/headers';
import { verifySessionToken } from './tokens';

export class HttpError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

export async function requireSession(_request: Request) {
  const jar = await cookies();
  const token = jar.get('sid')?.value;
  const session = token ? await verifySessionToken(token) : null;
  if (!session) throw new HttpError(401, 'Sign in required');
  if (session.role !== 'admin') throw new HttpError(403, 'Forbidden');
  return session;
}
