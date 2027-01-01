'use server';

import { revalidatePath } from 'next/cache';
import { db } from '@/lib/db';
import { requireAdmin } from '../../../lib/require-admin';

export async function deleteUser(formData: FormData) {
  await requireAdmin();
  const userId = String(formData.get('userId'));
  await db.user.delete({ where: { id: userId } });
  revalidatePath('/admin/users');
}
