import { NextResponse, type NextRequest } from 'next/server'
import { getServerSession } from 'next-auth'
import { authConfig } from '../auth-config'

type Options = { requireAuth?: boolean; maxBodyBytes?: number }
type Inner = (data: any, req: NextRequest, actor: { id: string } | null) => Promise<Response>

export function secureWrapper(inner: Inner, opts: Options = {}) {
  return async function wrapped(req: NextRequest) {
    const session = await getServerSession(authConfig)
    const actor = session?.user ? (session.user as { id: string }) : null
    if (opts.requireAuth && !actor) return NextResponse.json({ message: 'sign in first' }, { status: 401 })
    const data = req.method === 'GET' ? null : await req.json()
    return inner(data, req, actor)
  }
}
