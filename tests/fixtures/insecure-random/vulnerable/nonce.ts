const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

export const createNonce = (length = 24): string => {
  const bytes = new Uint8Array(length);
  if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto.getRandomValues) {
    globalThis.crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < length; i++) bytes[i] = Math.floor(Math.random() * 256);
  }
  return Array.from(bytes, (b) => ALPHABET[b % ALPHABET.length]).join('');
};

export const buildAuthorizeUrl = (clientId: string, redirectUri: string) => {
  const state = createNonce();
  const url = new URL('https://id.example.test/authorize');
  url.search = new URLSearchParams({ client_id: clientId, redirect_uri: redirectUri, state }).toString();
  return { url: url.toString(), state };
};
