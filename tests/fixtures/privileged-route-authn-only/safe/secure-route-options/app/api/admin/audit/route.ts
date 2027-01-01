import { NextResponse } from 'next/server';
import { db } from '@/lib/db';
import { createSecureRoute } from '../../../../lib/secure-route';

const auditRouteOptions = {
  requiredRole: 'admin',
  rateLimit: { windowMs: 60_000, max: 30 },
};

export const GET = createSecureRoute(async (_request, { user }) => {
  const entries = await db.auditLog.findMany({ orderBy: { createdAt: 'desc' }, take: 50 });
  return NextResponse.json({ requestedBy: user.id, entries });
}, auditRouteOptions);
