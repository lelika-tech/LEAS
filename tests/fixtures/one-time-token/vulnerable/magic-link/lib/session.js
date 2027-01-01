
const crypto = require('crypto');
const { pool } = require('./db');

async function createSession(res, userId) {
  const id = crypto.randomBytes(32).toString('base64url');
  await pool.query(
    "INSERT INTO sessions (id, user_id, expires_at) VALUES ($1, $2, now() + interval '7 days')",
    [id, userId],
  );
  res.setHeader('Set-Cookie', `sid=${id}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=604800`);
}

module.exports = { createSession };
