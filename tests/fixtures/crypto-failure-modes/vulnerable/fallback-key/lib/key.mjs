
import { createHash } from 'node:crypto';

const secret = process.env.ENCRYPTION_SECRET || 'changeme-local-encryption-secret';

export const encryptionKey = createHash('sha256').update(secret).digest();
