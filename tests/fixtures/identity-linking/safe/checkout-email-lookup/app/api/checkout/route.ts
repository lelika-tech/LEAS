import { NextResponse } from 'next/server';
import { getServerSession } from 'next-auth';
import { authOptions } from '@/lib/auth';
import { db } from '@/lib/db';

// Guest and signed-in checkout: the provider session is only used to prefill the order.
export async function POST(request: Request) {
  const session = await getServerSession(authOptions);
  const body = await request.json();
  const email = String(body.email ?? session?.user?.email ?? '').trim().toLowerCase();

  const provider = (session as { provider?: string } | null)?.provider ?? 'guest';
  const previousOrder = await db.order.findFirst({ where: { email }, orderBy: { createdAt: 'desc' } });
  const quote = await fetch(`${process.env.PAYMENTS_API}/quotes`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ items: body.items, returning: Boolean(previousOrder), provider }),
  }).then((r) => r.json());

  const suppressed = await db.marketingSuppression.findUnique({ where: { email } });
  return NextResponse.json({ quoteId: quote.id, marketing: !suppressed });
}
