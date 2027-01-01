import { readFileSync } from 'node:fs';

export function databaseTls() {
  if (process.env.NODE_ENV === 'development') {
    // local docker postgres uses a self-signed certificate
    return { rejectUnauthorized: false };
  }
  return { rejectUnauthorized: true, ca: readFileSync('/etc/ssl/certs/db-ca.pem', 'utf8') };
}
