#!/usr/bin/env ts-node
// Operator script: issues a service token for a local integration test run.
import { SignJWT } from 'jose';

async function main() {
  const secret = new TextEncoder().encode(process.env.SERVICE_SECRET ?? '');
  const accessToken = await new SignJWT({ svc: process.argv[2] ?? 'local' })
    .setProtectedHeader({ alg: 'HS256' })
    .setExpirationTime('1h')
    .sign(secret);
  console.log(`export SERVICE_TOKEN=${accessToken}`);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
