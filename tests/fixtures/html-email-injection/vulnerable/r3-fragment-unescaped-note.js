import { Resend } from 'resend'

const resend = new Resend(process.env.RESEND_API_KEY)
const money = new Intl.NumberFormat('sv-SE', { style: 'currency', currency: 'SEK' })

function escapeHtml(value) {
  return String(value).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
}

export async function POST(request) {
  const { email, lines } = await request.json()

  const rows = lines
    .map((line) => `<tr><td>${escapeHtml(line.sku)}</td><td>${line.note}</td><td>${money.format(line.unitPrice / 100)}</td></tr>`)
    .join('')

  await resend.emails.send({
    from: 'Shop <shop@example.com>',
    to: email,
    subject: 'Order received',
    html: `<table>${rows}</table>`,
  })
  return Response.json({ ok: true })
}
