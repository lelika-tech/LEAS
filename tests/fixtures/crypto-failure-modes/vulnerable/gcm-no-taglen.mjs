
import { createDecipheriv } from 'node:crypto';

const key = Buffer.from(process.env.SECRETS_KEY ?? '', 'base64');
if (key.length !== 32) {
  throw new Error('SECRETS_KEY must be a base64-encoded 32-byte key');
}

export function openSecret(serialized) {
  const [ivHex, tagHex, ciphertextHex] = serialized.split(':');
  const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(ivHex, 'hex'));
  decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
  const plain = Buffer.concat([
    decipher.update(Buffer.from(ciphertextHex, 'hex')),
    decipher.final(),
  ]);
  return plain.toString('utf8');
}
