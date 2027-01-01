export const flags = {
  skipEmailVerification:
    process.env.NODE_ENV !== 'production' && process.env.SKIP_EMAIL_VERIFICATION === 'true',
  allowSignups: process.env.ALLOW_SIGNUPS === 'true',
};
