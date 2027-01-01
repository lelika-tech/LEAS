import type { PayloadHandler } from 'payload'

export const myInvoices: PayloadHandler = async (req) => {
  if (!req.user) return Response.json({ message: 'Sign in first' }, { status: 401 })

  const page = Number(req.searchParams.get('page') ?? 1)
  const invoices = await req.payload.find({
    collection: 'invoices',
    where: {
      and: [
        { organisation: { equals: req.user.organisationId } },
        { status: { not_equals: 'draft' } },
      ],
    },
    page,
    overrideAccess: true,
  })
  return Response.json(invoices)
}
