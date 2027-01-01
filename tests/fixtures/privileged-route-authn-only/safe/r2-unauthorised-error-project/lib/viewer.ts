export class UnauthorisedViewer extends Error {}

export async function loadViewer(req: Request): Promise<{ id: string; role: string }> {
  const session = await getServerSession(req)
  const viewer = session?.user ?? null
  if (!viewer) throw new UnauthorisedViewer()
  return viewer
}

declare function getServerSession(req: Request): Promise<{ user: { id: string; role: string } | null } | null>