'use server';

import { loadAttempt, saveAttempt } from '@/lib/attempt-store';
import { verifyPin } from '@/lib/pin';

const MAX_ATTEMPTS = 5;

export async function confirmPin(userId: string, pin: string) {
  const record = await loadAttempt(userId);
  if (record.attempts >= MAX_ATTEMPTS) {
    return { ok: false, error: 'Too many attempts' };
  }
  const ok = await verifyPin(userId, pin);
  if (!ok) {
    await saveAttempt(userId, { attempts: record.attempts + 1 });
    return { ok: false, error: 'Wrong PIN' };
  }
  await saveAttempt(userId, { attempts: 0 });
  return { ok: true };
}
