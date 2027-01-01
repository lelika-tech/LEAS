import { cookies } from 'next/headers';
import { peekClaims } from '../../lib/claims';

export default async function AccountBadge() {
  const token = (await cookies()).get('session')?.value;
  if (!token) return null;
  const claims = peekClaims(token);
  console.info('badge render', claims.name);
  return (
    <p>
      Signed in as {claims.name ?? 'guest'} until {new Date((claims.exp ?? 0) * 1000).toLocaleTimeString()}
    </p>
  );
}
