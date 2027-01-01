'use server';

import { cookies } from 'next/headers';
import { verifyPin } from '@/lib/pin';

const MAX_TRIES = 5;

export async function confirmPin(userId: string, pin: string) {
  const store = await cookies();
  const tries = Number(store.get('pin_tries')?.value ?? 0);
  if (tries >= MAX_TRIES) {
    return { ok: false, error: 'Too many attempts' };
  }
  const ok = await verifyPin(userId, pin);
  if (!ok) {
    store.set('pin_tries', String(tries + 1), { httpOnly: true });
    return { ok: false, error: 'Wrong PIN' };
  }
  store.delete('pin_tries');
  return { ok: true };
}
