import type { PayloadHandler } from 'payload'

export const archiveListing: PayloadHandler = async (req) => {
  const user = req.user
  if (!user) {
    return Response.json({ message: 'Sign in first' }, { status: 401 })
  }
  const listingId = req.routeParams?.listingId as string

  const listing = await req.payload.findByID({ collection: 'listings', id: listingId, depth: 0, overrideAccess: true })
  const ownerId = typeof listing.seller === 'object' ? listing.seller.id : listing.seller
  if (ownerId !== user.id) {
    return Response.json({ message: 'Not your listing' }, { status: 403 })
  }

  const updated = await req.payload.update({
    collection: 'listings',
    id: listingId,
    data: { status: 'archived' },
    overrideAccess: true,
  })
  return Response.json(updated)
}
