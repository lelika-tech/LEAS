import { db } from './db.mjs';

export async function listOrders(ctx) {
  const accountId = ctx.state.session?.accountId;
  ctx.assert(accountId, 401, 'account required');
  const rows = await db('orders')
    .select('id', 'total', 'status', 'created_at')
    .where('account_id', accountId)
    .orderBy('created_at', 'desc')
    .limit(25);
  ctx.set('Cache-Control', 'private, no-store');
  ctx.body = rows;
}
