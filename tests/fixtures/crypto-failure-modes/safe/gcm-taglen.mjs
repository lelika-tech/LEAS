
import { createDecipheriv } from 'node:crypto';

const TAG_LENGTH = 16;
const key = Buffer.from(process.env.SECRETS_KEY ?? '', 'base64');
if (key.length !== 32) {
  throw new Error('SECRETS_KEY must be a base64-encoded 32-byte key');
}

export function openSecret(serialized) {
  const [ivHex, tagHex, ciphertextHex] = serialized.split(':');
  const tag = Buffer.from(tagHex, 'hex');
  if (tag.length !== TAG_LENGTH) {
    throw new Error('Invalid authentication tag');
  }
  const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(ivHex, 'hex'));
  decipher.setAuthTag(tag);
  const plain = Buffer.concat([
    decipher.update(Buffer.from(ciphertextHex, 'hex')),
    decipher.final(),
  ]);
  return plain.toString('utf8');
}
