import type { NextConfig } from "next";

const apiOrigin = process.env.SENTINEL_API_INTERNAL_URL ?? "http://sentinel-api:8080";
const config: NextConfig = {
  output: "standalone",
  poweredByHeader: false,
  async rewrites() {
    return [
      { source: "/api/:path*", destination: apiOrigin + "/api/:path*" },
      { source: "/healthz", destination: apiOrigin + "/healthz" }
    ];
  }
};
export default config;
