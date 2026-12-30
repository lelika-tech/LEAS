import { buildConfig } from 'payload';

export default buildConfig({
  secret: process.env.PAYLOAD_SECRET || '',
  collections: [
    {
      slug: 'users',
      auth: {
        tokenExpiration: 7200,
        // ruleid: leas-cookie-secure-disabled
        cookies: { secure: false, sameSite: 'None' },
      },
      fields: [],
    },
  ],
});
