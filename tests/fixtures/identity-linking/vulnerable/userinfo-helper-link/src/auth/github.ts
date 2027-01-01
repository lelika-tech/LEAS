import { Router } from 'express';
import { linkOrCreateMember } from './members';

export const githubCallback = Router();

githubCallback.get('/auth/github/callback', async (req, res) => {
  const tokenResponse = await fetch('https://github.com/login/oauth/access_token', {
    method: 'POST',
    headers: { accept: 'application/json', 'content-type': 'application/json' },
    body: JSON.stringify({ client_id: process.env.GH_ID, client_secret: process.env.GH_SECRET, code: req.query.code }),
  }).then((r) => r.json());
  const userinfo = await fetch('https://api.github.com/user', {
    headers: { authorization: `Bearer ${tokenResponse.access_token}` },
  }).then((r) => r.json());

  const member = await linkOrCreateMember(userinfo.email, String(userinfo.id));
  req.session.memberId = member.id;
  res.redirect('/');
});
