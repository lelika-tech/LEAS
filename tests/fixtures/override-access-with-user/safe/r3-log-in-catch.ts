import type { PayloadHandler } from 'payload'

export const resendReceipt: PayloadHandler = async (req) => {
  const user = req.user
  if (!user) return Response.json({ message: 'Sign in first' }, { status: 401 })

  const logEntry = await req.payload.create({
    collection: 'mail-logs',
    data: { recipient: user.email, template: 'receipt', status: 'queued' },
    user,
  })
  try {
    await req.payload.sendEmail({ to: user.email, subject: 'Your receipt', html: '<p>Attached.</p>' })
  } catch (error) {
    await req.payload.update({
      collection: 'mail-logs',
      id: logEntry.id,
      data: { status: 'failed', error: String(error) },
      overrideAccess: true,
    })
  }
  return Response.json({ ok: true })
}
