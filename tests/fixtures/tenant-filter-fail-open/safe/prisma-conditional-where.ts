import { NextResponse } from 'next/server';
import { auth } from '@/auth';
import { prisma } from '@/lib/prisma';

export async function GET() {
  const session = await auth();
  if (!session?.user) {
    return NextResponse.json({ error: 'unauthenticated' }, { status: 401 });
  }
  const tenantId = session.user.tenantId;
  if (!tenantId) {
    return NextResponse.json({ error: 'no tenant' }, { status: 403 });
  }
  const where = { archived: false, tenantId };
  const invoices = await prisma.invoice.findMany({ where, take: 50, orderBy: { issuedAt: 'desc' } });
  return NextResponse.json(invoices, { headers: { 'Cache-Control': 'private, no-store' } });
}
