import { cookies } from 'next/headers';
import { redirect } from 'next/navigation';
import { peekClaims } from '../../lib/claims';

export default async function AdminLayout({ children }: { children: React.ReactNode }) {
  const token = (await cookies()).get('session')?.value;
  if (!token) redirect('/login');
  const claims = peekClaims(token);
  if (claims.role !== 'admin') redirect('/');
  return <section>{children}</section>;
}
