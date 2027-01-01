
import { createHash } from 'node:crypto';

const secret = process.env.ENCRYPTION_SECRET;
if (!secret || secret.length < 32) {
  throw new Error('ENCRYPTION_SECRET must be set to at least 32 characters');
}

export const encryptionKey = createHash('sha256').update(secret).digest();
