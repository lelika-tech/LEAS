const CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

export function randomString(len: number): string {
  let out = '';
  while (out.length < len) {
    out += CHARS.charAt(Math.floor(Math.random() * CHARS.length));
  }
  return out;
}
