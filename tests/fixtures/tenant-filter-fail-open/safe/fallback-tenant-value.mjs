import { prisma } from './db.mjs';
import { currentUser } from './auth.mjs';

export async function listOrders(req, res) {
  const user = await currentUser(req);
  if (!user) return res.status(401).end();
  const tenantId = user.vendorId || user.id;
  const orders = await prisma.order.findMany({
    where: { ...(tenantId && { tenantId }), status: 'open' },
    take: 25,
  });
  return res.json(orders);
}
