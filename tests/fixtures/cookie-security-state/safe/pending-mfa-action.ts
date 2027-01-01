
'use server';

import { cookies } from 'next/headers';
import { authenticator } from 'otplib';
import { db } from '@/lib/db';
import { createSession } from '@/lib/session';

export async function completeMfaLogin(formData: FormData) {
  const store = cookies();
  const pendingId = store.get('pending_mfa')?.value;
  if (!pendingId) return { error: 'Sign-in expired, please start again' };

  const pending = await db.pendingLogin.findFirst({
    where: { id: pendingId, expiresAt: { gt: new Date() } },
    include: { user: true },
  });
  if (!pending?.user.totpSecret) return { error: 'Sign-in expired, please start again' };

  const valid = authenticator.verify({ token: String(formData.get('code')), secret: pending.user.totpSecret });
  if (!valid) return { error: 'Invalid code' };

  const { count } = await db.pendingLogin.deleteMany({ where: { id: pendingId, expiresAt: { gt: new Date() } } });
  if (count !== 1) return { error: 'Sign-in expired, please start again' };

  store.delete('pending_mfa');
  await createSession(pending.userId);
  return { ok: true };
}
