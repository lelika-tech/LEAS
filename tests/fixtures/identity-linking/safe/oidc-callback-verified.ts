
import { NextRequest, NextResponse } from 'next/server';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { prisma } from '@/lib/prisma';
import { createSession } from '@/lib/session';

const jwks = createRemoteJWKSet(new URL(process.env.OIDC_JWKS_URL as string));

export async function POST(request: NextRequest) {
  const { idToken } = await request.json();
  const { payload } = await jwtVerify(idToken, jwks, {
    issuer: process.env.OIDC_ISSUER,
    audience: process.env.OIDC_CLIENT_ID,
  });
  if (payload.email_verified !== true) {
    return NextResponse.json({ error: 'Email address must be verified' }, { status: 403 });
  }
  const email = String(payload.email).toLowerCase();

  let user = await prisma.user.findUnique({ where: { email } });
  if (!user) {
    user = await prisma.user.create({ data: { email, name: String(payload.name ?? '') } });
  }
  await prisma.account.upsert({
    where: { provider_subject: { provider: 'oidc', subject: String(payload.sub) } },
    update: {},
    create: { provider: 'oidc', subject: String(payload.sub), userId: user.id },
  });
  await createSession(user.id);
  return NextResponse.json({ ok: true });
}
