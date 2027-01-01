/** @type {import('next').NextConfig} */
module.exports = {
  async headers() {
    return [
      {
        source: '/api/og/:path*',
        headers: [{ key: 'Cache-Control', value: 'public, s-maxage=86400, immutable' }],
      },
      {
        source: '/:all*(svg|png|jpg|webp|woff2)',
        headers: [{ key: 'Cache-Control', value: 'public, max-age=31536000, immutable' }],
      },
      {
        source: '/api/user/:path*',
        headers: [{ key: 'Cache-Control', value: 'private, no-store' }],
      },
    ];
  },
};
