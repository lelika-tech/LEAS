export const anyImage = ['image/*'];

export function servedFileHeaders(headers: Headers): Headers {
  headers.set('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; sandbox");
  headers.set('X-Content-Type-Options', 'nosniff');
  return headers;
}
