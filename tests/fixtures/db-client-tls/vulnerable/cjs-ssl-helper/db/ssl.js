'use strict';

function sslOptions(env) {
  if (env === 'development') {
    return false;
  }
  return { rejectUnauthorized: false };
}

module.exports = { sslOptions };
