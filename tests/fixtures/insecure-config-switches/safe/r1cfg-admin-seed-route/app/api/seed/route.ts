import { NextResponse } from 'next/server';
import { auth } from '@/auth';
import { seedDemoData } from '@/lib/seed';

export async function POST() {
  const session = await auth();
  if (!session?.user || session.user.role !== 'admin') {
    return NextResponse.json({ error: 'forbidden' }, { status: 403 });
  }
  const created = await seedDemoData();
  return NextResponse.json({ created });
}
