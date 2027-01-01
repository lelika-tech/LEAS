import { loadViewer, UnauthorisedViewer } from '../../../../lib/viewer'

export async function PUT(req: Request) {
  try {
    await loadViewer(req)
  } catch (e) {
    if (e instanceof UnauthorisedViewer) return new Response('denied', { status: 401 })
    throw e
  }
  const patch = await req.json()
  await systemSettings.update({ data: patch })
  return Response.json({ saved: true })
}

declare const systemSettings: { update(a: unknown): Promise<void> }