
import { createHmac, timingSafeEqual } from 'crypto';

function requireSecret(): string {
  const value = process.env.WEBHOOK_SIGNING_SECRET;
  if (!value) throw new Error('WEBHOOK_SIGNING_SECRET is required');
  return value;
}

export class WebhookSigner {
  private readonly key = requireSecret();

  sign(body: string, timestamp: number): string {
    return createHmac('sha256', this.key).update(`${timestamp}.${body}`).digest('hex');
  }

  verify(body: string, timestamp: number, signature: string): boolean {
    if (Math.abs(Date.now() / 1000 - timestamp) > 300) return false;
    const expected = Buffer.from(this.sign(body, timestamp), 'hex');
    const actual = Buffer.from(signature, 'hex');
    return expected.length === actual.length && timingSafeEqual(expected, actual);
  }
}
