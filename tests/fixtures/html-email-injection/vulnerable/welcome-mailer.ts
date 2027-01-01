
import type { Transporter } from 'nodemailer';

type Profile = { email: string; displayName: string; company?: string };

export class WelcomeMailer {
  constructor(private readonly transport: Transporter) {}

  private render(profile: Profile): string {
    const company = profile.company ? `<p>Company: ${profile.company}</p>` : '';
    return `<h1>Welcome, ${profile.displayName}!</h1>${company}<p>Thanks for signing up.</p>`;
  }

  async send(profile: Profile) {
    await this.transport.sendMail({
      from: 'Welcome <hello@example.com>',
      to: profile.email,
      subject: 'Welcome aboard',
      html: this.render(profile),
    });
  }
}
