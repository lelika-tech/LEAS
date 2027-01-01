
const crypto = require('crypto');
const { pool } = require('./db');

const hashToken = (token) => crypto.createHash('sha256').update(token).digest('hex');

async function findLoginToken(token) {
  const { rows } = await pool.query(
    'SELECT id, user_id, expires_at, used_at FROM login_tokens WHERE token_hash = $1',
    [hashToken(token)],
  );
  return rows[0] || null;
}

async function markUsed(id) {
  await pool.query('UPDATE login_tokens SET used_at = now() WHERE id = $1', [id]);
}

module.exports = { findLoginToken, markUsed };
