import { db } from './db';

export class NotFoundError extends Error {}

export async function getUserOrThrow(userId: string) {
  const user = await db.users.findById(userId);
  if (!user) {
    throw new NotFoundError('User not found');
  }
  return user;
}

export async function getUserEmail(userId: string): Promise<string> {
  const user = await getUserOrThrow(userId);
  return user.email;
}
