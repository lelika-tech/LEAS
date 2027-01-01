import { NextResponse } from 'next/server';
import { auth } from '@/auth';
import { getBillingSummary } from '@/lib/billing';

export async function GET() {
  const session = await auth();
  if (!session?.user) {
    return NextResponse.json({ error: 'unauthenticated' }, { status: 401 });
  }
  return NextResponse.json(await getBillingSummary(session.user.id));
}
