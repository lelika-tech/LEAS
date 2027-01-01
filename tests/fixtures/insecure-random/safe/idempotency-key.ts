import type { AxiosInstance } from 'axios';

export function newIdempotencyKey(): string {
  return `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
}

export async function createPayment(api: AxiosInstance, body: { amountCents: number; currency: string }) {
  const { data } = await api.post('/payments', body, {
    headers: { 'Idempotency-Key': newIdempotencyKey() },
  });
  return data;
}
