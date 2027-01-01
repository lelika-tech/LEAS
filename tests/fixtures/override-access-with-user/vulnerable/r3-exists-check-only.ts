import type { PayloadHandler } from 'payload'

export const renameListing: PayloadHandler = async (req) => {
  const user = req.user
  if (!user) return Response.json({ message: 'Sign in first' }, { status: 401 })
  const listingId = req.routeParams?.listingId as string
  const body = await req.json!()

  const listing = await req.payload.findByID({ collection: 'listings', id: listingId, overrideAccess: true })
  if (!listing) return Response.json({ message: 'Not found' }, { status: 404 })

  const updated = await req.payload.update({
    collection: 'listings',
    id: listingId,
    data: { title: body.title, editedBy: user.id },
    overrideAccess: true,
  })
  return Response.json(updated)
}
