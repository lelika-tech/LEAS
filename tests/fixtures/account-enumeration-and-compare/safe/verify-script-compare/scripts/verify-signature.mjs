import { createHmac } from 'node:crypto';
import { readFile } from 'node:fs/promises';

// Offline check that a recorded webhook fixture was signed with the staging secret.
const [, , payloadPath, recordedSignature] = process.argv;
const secret = process.env.STAGING_WEBHOOK_SECRET ?? '';
const payload = await readFile(payloadPath);
const expectedSignature = createHmac('sha256', secret).update(payload).digest('hex');

if (recordedSignature === expectedSignature) {
  console.log('signature ok');
} else {
  console.error('signature mismatch');
  process.exitCode = 1;
}
