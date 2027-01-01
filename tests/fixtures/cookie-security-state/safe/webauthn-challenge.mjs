
import { generateAuthenticationOptions, verifyAuthenticationResponse } from '@simplewebauthn/server';

export class PasskeyController {
  constructor(credentials, sessions, challenges) {
    this.credentials = credentials;
    this.sessions = sessions;
    this.challenges = challenges;
  }

  options = async (req, res) => {
    const options = await generateAuthenticationOptions({ rpID: process.env.RP_ID });
    await this.challenges.save(req.sessionID, options.challenge, 120);
    res.json(options);
  };

  verify = async (req, res) => {
    const expectedChallenge = await this.challenges.take(req.sessionID);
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
    res.json({ ok: true });
  };
}
