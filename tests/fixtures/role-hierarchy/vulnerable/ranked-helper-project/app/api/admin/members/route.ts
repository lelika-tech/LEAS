import { NextResponse } from 'next/server';
import { auth } from '@/auth';
import { db } from '@/lib/db';
import { authorize } from '../../../../lib/authorize';

export async function DELETE(request: Request) {
  const session = await auth();
  if (!session?.user) {
    return NextResponse.json({ error: 'unauthenticated' }, { status: 401 });
  }
  try {
    authorize(session.user.role, 'admin');
  } catch {
    return NextResponse.json({ error: 'forbidden' }, { status: 403 });
  }
  const { memberId } = await request.json();
  await db.member.delete({ where: { id: String(memberId) } });
  return NextResponse.json({ ok: true });
}
