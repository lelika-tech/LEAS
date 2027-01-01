
import { NextRequest, NextResponse } from 'next/server';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { linkByEmail } from '../../../../lib/link-account';
import { startSession } from '@/lib/session';

const jwks = createRemoteJWKSet(new URL(process.env.IDP_JWKS_URL as string));

type IdClaims = { sub: string; email?: string; phone_number_verified?: boolean };

export async function POST(request: NextRequest) {
  const form = await request.formData();
  const { payload } = await jwtVerify(String(form.get('id_token')), jwks, {
    issuer: process.env.IDP_ISSUER,
    audience: process.env.IDP_CLIENT_ID,
  });
  const claims = payload as unknown as IdClaims;

  if (!claims.phone_number_verified) {
    return NextResponse.json({ error: 'Verification required' }, { status: 403 });
  }
  if (!claims.email) {
    return NextResponse.json({ error: 'Email scope required' }, { status: 400 });
  }

  const user = await linkByEmail(claims.email, 'idp', claims.sub);
  await startSession(user.id);
  return NextResponse.redirect(new URL('/dashboard', request.url));
}
