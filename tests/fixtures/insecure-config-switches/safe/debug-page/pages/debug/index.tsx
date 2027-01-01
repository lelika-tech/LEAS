import type { GetServerSideProps } from 'next';

type Props = { buildId: string; node: string };

export const getServerSideProps: GetServerSideProps<Props> = async () => {
  if (process.env.NODE_ENV === 'production') {
    return { notFound: true };
  }
  return {
    props: {
      buildId: process.env.NEXT_PUBLIC_BUILD_ID ?? 'local',
      node: process.version,
    },
  };
};

export default function DebugPage({ buildId, node }: Props) {
  return (
    <main>
      <h1>Diagnostics</h1>
      <p>Build: {buildId}</p>
      <p>Node: {node}</p>
    </main>
  );
}
