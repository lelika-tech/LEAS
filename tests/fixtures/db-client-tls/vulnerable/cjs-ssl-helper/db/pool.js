'use strict';

const { Pool } = require('pg');
const { sslOptions } = require('./ssl');

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  max: 20,
  ssl: sslOptions(process.env.NODE_ENV),
});

module.exports = { pool };
