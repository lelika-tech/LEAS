const db = require('../db');

const MAX_PAGE = 50;

async function searchOrders(customerId, term, limit) {
  const pageSize = limit > MAX_PAGE ? MAX_PAGE : limit;
  return db('orders')
    .where({ customer_id: customerId })
    .andWhere('reference', 'ilike', `%${term}%`)
    .orderBy('created_at', 'desc')
    .limit(pageSize);
}

module.exports = { searchOrders };
