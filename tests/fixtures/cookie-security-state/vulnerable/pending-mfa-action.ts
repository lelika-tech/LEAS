
'use server';

import { cookies } from 'next/headers';
import { authenticator } from 'otplib';
import { db } from '@/lib/db';
import { createSession } from '@/lib/session';

export async function completeMfaLogin(formData: FormData) {
  const store = cookies();
  const pending = store.get('pending_mfa')?.value;
  if (!pending) return { error: 'Sign-in expired, please start again' };

  const { userId, exp } = JSON.parse(pending) as { userId: string; exp: number };
  if (Date.now() > exp) return { error: 'Sign-in expired, please start again' };

  const user = await db.user.findUnique({ where: { id: userId } });
  if (!user?.totpSecret) return { error: 'Invalid code' };

  const valid = authenticator.verify({ token: String(formData.get('code')), secret: user.totpSecret });
  if (!valid) return { error: 'Invalid code' };

  store.delete('pending_mfa');
  await createSession(user.id);
  return { ok: true };
}
