import { headers } from 'next/headers';
import { getPayload } from 'payload';
import config from '@payload-config';

export async function GET() {
  const payload = await getPayload({ config });
  const { user } = await payload.auth({ headers: await headers() });
  if (!user) return Response.json({ error: 'unauthorized' }, { status: 401 });

  const orders = await payload.find({
    collection: 'orders',
    where: { customer: { equals: user.id } },
    depth: 1,
    overrideAccess: true,
  });
  return Response.json(orders.docs);
}
