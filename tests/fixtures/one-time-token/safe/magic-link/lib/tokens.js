
const crypto = require('crypto');
const { pool } = require('./db');

const hashToken = (token) => crypto.createHash('sha256').update(token).digest('hex');

async function consumeLoginToken(token) {
  const { rows } = await pool.query(
    `UPDATE login_tokens
        SET used_at = now()
      WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()
  RETURNING user_id`,
    [hashToken(token)],
  );
  return rows.length === 1 ? rows[0].user_id : null;
}

module.exports = { consumeLoginToken };
