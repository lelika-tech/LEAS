import type { GetServerSideProps } from 'next';
import { getSession } from '@/lib/session';

type Props = { env: Record<string, string>; session: unknown };

export const getServerSideProps: GetServerSideProps<Props> = async ({ req }) => {
  const session = await getSession(req);
  const env = Object.fromEntries(
    Object.entries(process.env).map(([k, v]) => [k, String(v ?? '')]),
  );
  return { props: { env, session: session ?? null } };
};

export default function DebugPage({ env, session }: Props) {
  return (
    <main>
      <h1>Diagnostics</h1>
      <pre>{JSON.stringify(session, null, 2)}</pre>
      <pre>{JSON.stringify(env, null, 2)}</pre>
    </main>
  );
}
