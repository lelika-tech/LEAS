import { NextResponse, type NextRequest } from 'next/server'
import { getServerSession } from 'next-auth'
import { authConfig } from '../auth-config'

type Options = { requireAuth?: boolean; allowedRoles?: string[]; maxBodyBytes?: number }
type Inner = (data: any, req: NextRequest, actor: { id: string; kind: string } | null) => Promise<Response>

export function secureWrapper(inner: Inner, opts: Options = {}) {
  return async function wrapped(req: NextRequest) {
    const session = await getServerSession(authConfig)
    const actor = session?.user ? (session.user as { id: string; kind: string }) : null
    if (opts.requireAuth && !actor) return NextResponse.json({ message: 'sign in first' }, { status: 401 })
    if (opts.allowedRoles?.length && (!actor || !opts.allowedRoles.includes(actor.kind))) {
      return NextResponse.json({ message: 'not allowed' }, { status: 403 })
    }
    const data = req.method === 'GET' ? null : await req.json()
    return inner(data, req, actor)
  }
}
