import jwt from 'jsonwebtoken';
import { NextResponse } from 'next/server';
import { findUserByCredentials } from '@/lib/users';

export async function POST(request: Request) {
  const { email, password } = await request.json();
  const user = await findUserByCredentials(email, password);
  if (!user) return NextResponse.json({ error: 'invalid credentials' }, { status: 401 });

  const token = jwt.sign(
    {
      sub: user.id,
      role: user.role,
      ...(user.vendorId && { vendorId: user.vendorId }),
    },
    process.env.JWT_SIGNING_KEY as string,
    { expiresIn: '2h' },
  );
  return NextResponse.json({
    token,
    profile: { id: user.id, ...(user.vendorId ? { vendorId: user.vendorId } : {}) },
  });
}
