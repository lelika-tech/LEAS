'use server';

import { revalidatePath } from 'next/cache';
import { auth } from '@/auth';
import { db } from '@/lib/db';
import { isValidName } from '../../lib/validators/name';

export async function updateDisplayName(formData: FormData) {
  const session = await auth();
  if (!session?.user) throw new Error('Not signed in');
  const displayName = String(formData.get('displayName') ?? '');
  if (!isValidName(displayName)) {
    return { error: 'Invalid display name' };
  }
  await db.user.update({ where: { id: session.user.id }, data: { displayName } });
  revalidatePath('/settings');
  return { ok: true };
}
