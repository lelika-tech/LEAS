import { auth } from '@/auth';

export async function requireAdmin() {
  const session = await auth();
  if (!session?.user) {
    throw new Error('Not signed in');
  }
  if (session.user.role !== 'admin') {
    throw new Error('Forbidden');
  }
  return session.user;
}
