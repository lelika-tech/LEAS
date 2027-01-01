const db = require('../db');

async function searchOrders(customerId, term, limit) {
  return db('orders')
    .where({ customer_id: customerId })
    .andWhere('reference', 'ilike', `%${term}%`)
    .orderBy('created_at', 'desc')
    .limit(limit);
}

module.exports = { searchOrders };
