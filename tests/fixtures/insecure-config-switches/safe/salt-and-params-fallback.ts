import { pbkdf2Sync, randomBytes, createCipheriv } from 'node:crypto';

const PASSWORD_SALT = process.env.PASSWORD_SALT || 'app-static-salt-v1';
const iterations = Number(process.env.PBKDF2_ITERATIONS || '310000');
const keyLength = Number(process.env.DERIVED_KEY_LENGTH ?? '32');
const cipherAlgorithm = process.env.CIPHER_ALGORITHM || 'aes-256-gcm';
const turnstileSiteKey = process.env.NEXT_PUBLIC_TURNSTILE_SITE_KEY || '1x00000000000000000000AA';

function masterKey(): Buffer {
  const secret = process.env.MASTER_KEY;
  if (!secret) throw new Error('MASTER_KEY is required');
  return pbkdf2Sync(secret, PASSWORD_SALT, iterations, keyLength, 'sha512');
}

export function seal(text: string) {
  const iv = randomBytes(12);
  const cipher = createCipheriv(cipherAlgorithm as 'aes-256-gcm', masterKey(), iv, { authTagLength: 16 });
  const body = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
  return { iv, tag: cipher.getAuthTag(), body, widgetKey: turnstileSiteKey };
}
