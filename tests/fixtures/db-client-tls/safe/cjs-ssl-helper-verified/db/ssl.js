'use strict';

const fs = require('fs');

function sslOptions(env) {
  if (env === 'development') {
    return false;
  }
  return { rejectUnauthorized: true, ca: fs.readFileSync(process.env.DB_CA_PATH, 'utf8') };
}

module.exports = { sslOptions };
