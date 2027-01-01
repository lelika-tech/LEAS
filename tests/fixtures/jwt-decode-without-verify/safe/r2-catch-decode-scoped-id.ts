import jwt from 'jsonwebtoken'

export function workspaceFor(bearer: string): string | undefined {
  try {
    const verified = jwt.verify(bearer, process.env.SIGNING_KEY as string) as { workspaceId: string }
    return verified.workspaceId
  } catch (err) {
    const loose = jwt.decode(bearer) as { exp?: number } | null
    console.warn('rejected token', { expired: Boolean(loose?.exp && loose.exp * 1000 < Date.now()) })
    return undefined
  }
}