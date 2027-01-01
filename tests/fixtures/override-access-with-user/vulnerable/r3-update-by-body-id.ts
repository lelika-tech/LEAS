import type { PayloadHandler } from 'payload'

export const archiveListing: PayloadHandler = async (req) => {
  const user = req.user
  if (!user) {
    return Response.json({ message: 'Sign in first' }, { status: 401 })
  }
  const { listingId } = await req.json!()

  const updated = await req.payload.update({
    collection: 'listings',
    id: listingId,
    data: { status: 'archived', archivedBy: user.id },
    overrideAccess: true,
  })
  return Response.json(updated)
}
