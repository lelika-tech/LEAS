import { getPayload } from 'payload';
import config from '@payload-config';
import { listProjectsFor } from '../../../lib/projects';

export async function GET(request: Request) {
  const payload = await getPayload({ config });
  const { user } = await payload.auth({ headers: request.headers });
  if (!user) return Response.json({ error: 'unauthorized' }, { status: 401 });
  const search = new URL(request.url).searchParams.get('q') ?? '';
  const result = await listProjectsFor(payload, user, search.slice(0, 64));
  return Response.json(result.docs);
}
