
import type { Transporter } from 'nodemailer';

type OrderSummary = { email: string; orderNumber: number; itemCount: number; totalCents: number };

export class OrderSummaryMailer {
  constructor(private readonly transport: Transporter) {}

  private render(order: OrderSummary): string {
    const total = (order.totalCents / 100).toFixed(2);
    return `<h1>Order #${Number(order.orderNumber)}</h1>
      <p>Items: ${Number(order.itemCount)}</p>
      <p>Total: ${total} EUR</p>`;
  }

  async send(order: OrderSummary) {
    await this.transport.sendMail({
      from: 'Orders <orders@example.com>',
      to: order.email,
      subject: 'Your order confirmation',
      html: this.render(order),
    });
  }
}
