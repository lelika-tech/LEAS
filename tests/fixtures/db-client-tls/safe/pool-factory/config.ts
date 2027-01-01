import { readFileSync } from 'node:fs';

export const sslOptions = {
  rejectUnauthorized: true,
  ca: readFileSync('/etc/ssl/certs/db-ca.pem', 'utf8'),
};

export const poolDefaults = {
  max: 15,
  connectionTimeoutMillis: 5_000,
};
