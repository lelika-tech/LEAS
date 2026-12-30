const https = require('https');
const { Pool } = require('pg');

// ruleid: leas-tls-verification-disabled
const agent = new https.Agent({ rejectUnauthorized: false });
// ruleid: leas-tls-verification-disabled
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
const options = {};
// ruleid: leas-tls-verification-disabled
options.rejectUnauthorized = false;
// ruleid: leas-tls-verification-disabled
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } });
// ok: leas-tls-verification-disabled
const strict = new https.Agent({ rejectUnauthorized: true });
// ok: leas-tls-verification-disabled
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '1';

module.exports = { agent, options, pool, strict };
