
import { generateAuthenticationOptions, verifyAuthenticationResponse } from '@simplewebauthn/server';

export class PasskeyController {
  constructor(credentials, sessions) {
    this.credentials = credentials;
    this.sessions = sessions;
  }

  options = async (req, res) => {
    const options = await generateAuthenticationOptions({ rpID: process.env.RP_ID });
    res.cookie('webauthn_challenge', options.challenge, {
      httpOnly: true,
      secure: true,
      sameSite: 'strict',
      maxAge: 120_000,
    });
    res.json(options);
  };

  verify = async (req, res) => {
    const expectedChallenge = req.cookies.webauthn_challenge;
    const credential = await this.credentials.findById(req.body.id);
    if (!credential || !expectedChallenge) return res.status(400).json({ error: 'Invalid request' });

    const { verified, authenticationInfo } = await verifyAuthenticationResponse({
      response: req.body,
      expectedChallenge,
      expectedOrigin: process.env.APP_ORIGIN,
      expectedRPID: process.env.RP_ID,
      credential: { id: credential.id, publicKey: credential.publicKey, counter: credential.counter },
    });
    if (!verified) return res.status(401).json({ error: 'Authentication failed' });

    await this.credentials.updateCounter(credential.id, authenticationInfo.newCounter);
    await this.sessions.start(res, credential.userId);
    res.clearCookie('webauthn_challenge');
    res.json({ ok: true });
  };
}
