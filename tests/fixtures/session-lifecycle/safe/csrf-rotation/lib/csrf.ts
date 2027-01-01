import { createHash, randomBytes } from 'node:crypto';

export function generateCsrfToken() {
  return randomBytes(32).toString('base64url');
}

export function hashCsrfToken(token: string) {
  return createHash('sha256').update(token).digest('hex');
}

// Rotates the double-submit token; called after sensitive form posts.
export async function refreshCsrfToken(store: { set: (k: string, v: string) => Promise<void> }, sessionId: string) {
  const token = generateCsrfToken();
  await store.set(`csrf:${sessionId}`, hashCsrfToken(token));
  return token;
}
