
import passport from 'passport';
import { Strategy as OpenIDConnectStrategy } from 'passport-openidconnect';
import { users } from './db.mjs';
import { logger } from './logger.mjs';

const verify = async (issuer, profile, done) => {
  try {
    const email = profile.emails?.[0]?.value;
    const claims = profile._json ?? {};
    if (!claims.email_verified) {
      logger.warn('OIDC sign-in with unverified email', { issuer, sub: profile.id });
    }
    const account =
      (await users.findByEmail(email)) ??
      (await users.create({ email, displayName: profile.displayName }));
    await users.attachIdentity(account.id, { issuer, subject: profile.id });
    done(null, account);
  } catch (err) {
    done(err);
  }
};

passport.use(
  new OpenIDConnectStrategy(
    {
      issuer: process.env.OIDC_ISSUER,
      authorizationURL: process.env.OIDC_AUTHORIZATION_URL,
      tokenURL: process.env.OIDC_TOKEN_URL,
      userInfoURL: process.env.OIDC_USERINFO_URL,
      clientID: process.env.OIDC_CLIENT_ID,
      clientSecret: process.env.OIDC_CLIENT_SECRET,
      callbackURL: '/auth/callback',
    },
    verify,
  ),
);
