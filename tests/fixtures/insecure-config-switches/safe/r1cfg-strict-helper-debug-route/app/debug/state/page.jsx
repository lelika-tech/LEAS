import { notFound } from 'next/navigation';
import { enabled } from '../../../lib/runtime';
import { loadQueues } from '../../../lib/queues';

export default async function StatePage() {
  if (!enabled('ENABLE_DEBUG_PANEL')) notFound();
  const queues = await loadQueues();
  return (
    <main>
      <h1>Runtime state</h1>
      <pre>{JSON.stringify(queues, null, 2)}</pre>
    </main>
  );
}
