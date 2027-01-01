import { db } from './db.mjs';

export async function listOrders(ctx) {
  const accountId = ctx.state.session?.accountId;
  let query = db('orders').select('id', 'total', 'status', 'created_at');
  if (accountId) {
    query = query.where('account_id', accountId);
  }
  const rows = await query.orderBy('created_at', 'desc').limit(25);
  ctx.set('Cache-Control', 'private, no-store');
  ctx.body = rows;
}
