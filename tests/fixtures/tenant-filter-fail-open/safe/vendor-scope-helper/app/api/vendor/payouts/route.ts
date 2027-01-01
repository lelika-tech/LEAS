import { NextResponse } from 'next/server';
import { auth } from '@/auth';
import { prisma } from '@/lib/prisma';
import { scopeToVendor } from '../../../../lib/scope';

export async function GET() {
  const session = await auth();
  if (!session?.user) {
    return NextResponse.json({ error: 'unauthenticated' }, { status: 401 });
  }
  if (!session.user.vendorId) {
    return NextResponse.json({ error: 'forbidden' }, { status: 403 });
  }
  const where = scopeToVendor({ settled: true }, session.user.vendorId);
  const payouts = await prisma.payout.findMany({ where, take: 100 });
  return NextResponse.json(payouts, { headers: { 'Cache-Control': 'private, no-store' } });
}
