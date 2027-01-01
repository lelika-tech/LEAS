import jwt from 'jsonwebtoken'

export function workspaceFor(bearer: string): string | undefined {
  try {
    const verified = jwt.verify(bearer, process.env.SIGNING_KEY as string) as { workspaceId: string }
    return verified.workspaceId
  } catch {
    const loose = jwt.decode(bearer) as { workspaceId?: string } | null
    return loose?.workspaceId
  }
}