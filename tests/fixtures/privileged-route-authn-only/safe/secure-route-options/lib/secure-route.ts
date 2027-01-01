import { NextResponse } from 'next/server';
import { getServerSession } from 'next-auth';
import { authOptions } from './auth-options';

type Handler = (request: Request, ctx: { user: { id: string; role: string } }) => Promise<Response>;

export function createSecureRoute(handler: Handler, options: { requiredRole?: string }) {
  return async (request: Request) => {
    const session = await getServerSession(authOptions);
    if (!session?.user) return NextResponse.json({ error: 'unauthenticated' }, { status: 401 });
    const user = session.user as { id: string; role: string };
    if (options.requiredRole && user.role !== options.requiredRole) {
      return NextResponse.json({ error: 'forbidden' }, { status: 403 });
    }
    return handler(request, { user });
  };
}
