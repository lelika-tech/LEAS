'use strict';
const { createRemoteJWKSet, jwtVerify } = require('jose');

const keyCache = new Map();

async function loadIssuerKeys(issuer) {
  const response = await fetch(`${issuer}/.well-known/invite-signing-keys.json`, { headers: { accept: 'application/json' } });
  if (!response.ok) throw new Error('issuer keys unavailable');
  const jwks = await response.json();
  keyCache.set(issuer, { keys: jwks.keys, loadedAt: Date.now() });
  return jwks.keys;
}

async function verifyIdToken(idToken, issuer) {
  const keys = keyCache.get(issuer)?.keys || (await loadIssuerKeys(issuer));
  const { payload } = await jwtVerify(idToken, createRemoteJWKSet(new URL(`${issuer}/.well-known/jwks.json`)), { issuer });
  return { subject: payload.sub, keyCount: keys.length };
}

module.exports = { loadIssuerKeys, verifyIdToken };