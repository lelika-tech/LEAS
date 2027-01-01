import { cookies } from 'next/headers';
import { redirect } from 'next/navigation';
import { decodeProtectedHeader, jwtVerify } from 'jose';

function signingKey(): Uint8Array {
  const secret = process.env.SESSION_JWT_SECRET;
  if (!secret) throw new Error('SESSION_JWT_SECRET must be set');
  return new TextEncoder().encode(secret);
}

export default async function SessionInfoPage() {
  const token = (await cookies()).get('session')?.value;
  if (!token) redirect('/login');
  const verified = await jwtVerify(token, signingKey(), { algorithms: ['HS256'] }).catch(() => null);
  if (!verified) redirect('/login');
  const { payload } = verified;
  const header = decodeProtectedHeader(token);
  return (
    <section>
      <p>Signed in as {String(payload.sub)}</p>
      <p>Token algorithm: {header.alg}</p>
      <p>Expires: {new Date((payload.exp ?? 0) * 1000).toLocaleString()}</p>
    </section>
  );
}
