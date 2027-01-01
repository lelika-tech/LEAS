import { pbkdf2Sync, randomBytes, createCipheriv } from 'node:crypto';

const PASSWORD_SALT = process.env.PASSWORD_SALT || 'app-static-salt-v1';
const encryptionKey = process.env.ENCRYPTION_KEY || 'dev-encryption-key-change-me';

export function seal(text: string) {
  const key = pbkdf2Sync(encryptionKey, PASSWORD_SALT, 310000, 32, 'sha512');
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
  const body = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
  return { iv, tag: cipher.getAuthTag(), body };
}
