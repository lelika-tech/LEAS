'use server';

import { revalidatePath } from 'next/cache';
import { auth } from '@/auth';
import { db } from '@/lib/db';

export async function deleteUser(formData: FormData) {
  const session = await auth();
  if (!session?.user) {
    throw new Error('Not signed in');
  }
  const userId = String(formData.get('userId'));
  await db.user.delete({ where: { id: userId } });
  revalidatePath('/admin/users');
}
