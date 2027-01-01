export const flags = {
  skipEmailVerification: Boolean(process.env.SKIP_EMAIL_VERIFICATION),
  allowSignups: process.env.ALLOW_SIGNUPS === 'true',
};
