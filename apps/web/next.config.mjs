/** @type {import('next').NextConfig} */
const nextConfig = {
  // A static export: the internal deployment is one process on one port, so the API serves the
  // built pages itself. Tradeoff, recorded in the docs: no SSR, no server actions.
  output: "export",
  trailingSlash: true,
  images: { unoptimized: true },
  reactStrictMode: true,
};
export default nextConfig;
