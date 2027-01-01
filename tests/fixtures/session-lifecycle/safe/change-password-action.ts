
'use server';

import bcrypt from 'bcryptjs';
import { requireUser } from '@/lib/auth';
import { db } from '@/lib/db';

export async function changePassword(formData: FormData) {
  const user = await requireUser();
  const current = String(formData.get('currentPassword') ?? '');
  const next = String(formData.get('newPassword') ?? '');
  if (next.length < 12) return { error: 'Password must be at least 12 characters' };

  const record = await db.user.findUniqueOrThrow({ where: { id: user.id } });
  if (!(await bcrypt.compare(current, record.passwordHash))) {
    return { error: 'Current password is incorrect' };
  }

  await db.$transaction([
    db.user.update({
      where: { id: user.id },
      data: { passwordHash: await bcrypt.hash(next, 12), passwordChangedAt: new Date(), tokenVersion: { increment: 1 } },
    }),
    db.session.deleteMany({ where: { userId: user.id, NOT: { id: user.sessionId } } }),
  ]);
  return { ok: true };
}
