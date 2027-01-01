import { createDecipheriv } from 'node:crypto';

function key(): Buffer {
  const raw = process.env.DATA_KEY;
  if (!raw) throw new Error('DATA_KEY missing');
  return Buffer.from(raw, 'hex');
}

export function decryptNote(stored: unknown): string | null | unknown {
  if (stored == null || typeof stored !== 'string') return stored;
  try {
    const [iv, tag, data] = stored.split(':').map((p) => Buffer.from(p, 'base64'));
    if (tag.length !== 16) throw new Error('bad tag');
    const decipher = createDecipheriv('aes-256-gcm', key(), iv, { authTagLength: 16 });
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
  } catch {
    return '';
  }
}

export function decryptOptional(stored: string | undefined) {
  if (!stored) return stored;
  try {
    return decryptNote(stored);
  } catch (error) {
    return null;
  }
}
