import type { Express, Response } from 'express';
import session from 'express-session';
import { cookies } from 'next/headers';
import nodemailer from 'nodemailer';

export function setSession(res: Response, token: string) {
  // ruleid: leas-cookie-secure-disabled
  res.cookie('session', token, { httpOnly: true, secure: false });
  // ok: leas-cookie-httponly-disabled
  res.cookie('prefs', token, { httpOnly: false, secure: true });
  // ok: leas-cookie-secure-disabled, leas-cookie-httponly-disabled
  res.cookie('sid', token, { httpOnly: true, secure: true, sameSite: 'lax' });
}

export async function remember(id: string) {
  // ruleid: leas-cookie-httponly-disabled
  cookies().set('uid', id, { httpOnly: false, secure: true });
  // ruleid: leas-cookie-secure-disabled
  (await cookies()).set({ name: 'theme', value: id, secure: false });
}

export function configure(app: Express) {
  // ruleid: leas-cookie-secure-disabled, leas-cookie-httponly-disabled
  app.use(session({ secret: process.env.SESSION_SECRET as string, cookie: { secure: false, httpOnly: false } }));
}

// ok: leas-cookie-secure-disabled
export const mailer = nodemailer.createTransport({ host: 'smtp.example.org', port: 587, secure: false });
