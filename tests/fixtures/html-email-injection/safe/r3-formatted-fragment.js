import { Resend } from 'resend'

const resend = new Resend(process.env.RESEND_API_KEY)
const money = new Intl.NumberFormat('sv-SE', { style: 'currency', currency: 'SEK' })

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
}

function formatPrice(cents) {
  return money.format(cents / 100)
}

export async function POST(request) {
  const { email, lines, discount } = await request.json()

  const subtotal = lines.reduce((sum, line) => sum + line.unitPrice * line.quantity, 0)
  const grandTotal = subtotal - Number(discount ?? 0)
  const rows = lines
    .map((line) => `<tr><td>${escapeHtml(line.title)}</td><td>${line.quantity * 1}</td><td>${formatPrice(line.unitPrice)}</td></tr>`)
    .join('')
  const savings = (Number(discount) / 100).toLocaleString('sv-SE')
  const vat = Math.round(grandTotal * 0.25)

  await resend.emails.send({
    from: 'Shop <shop@example.com>',
    to: email,
    subject: 'Order received',
    html: `<table>${rows}</table><p>Discount: ${savings}</p><p>VAT: ${vat}</p><p>Total: ${money.format(grandTotal / 100)}</p>`,
  })
  return Response.json({ ok: true })
}
