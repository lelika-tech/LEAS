import { Router } from 'express';
import { createSession } from './sessions.mjs';
import { findUserById } from './users.mjs';

export const demoRouter = Router();

demoRouter.get('/demo/login-as/:userId', async (req, res) => {
  const user = await findUserById(req.params.userId);
  if (!user) return res.status(404).end();
  const sid = await createSession(user.id);
  res.cookie('sid', sid, { httpOnly: true, secure: true, sameSite: 'lax' });
  res.redirect('/dashboard');
});
