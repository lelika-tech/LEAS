/** @type {import('next').NextConfig} */
const nextConfig = {
  async headers() {
    return [
      {
        source: '/_next/static/:path*',
        headers: [{ key: 'Cache-Control', value: 'public, max-age=31536000, immutable' }],
      },
      {
        source: '/api/account/:path*',
        headers: [{ key: 'Cache-Control', value: 'public, s-maxage=120' }],
      },
    ];
  },
};

export default nextConfig;
