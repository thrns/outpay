import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  /* config options here */
  reactCompiler: true,
  async headers() {
    return [
      {
        // Deny framing everywhere by default. The customer-facing payment
        // page (/checkout/[id]) renders the exact payout wallet, amount,
        // and a wallet-initiation control, which makes it a clickjacking
        // target if a third-party site can embed it in an <iframe>. There
        // is currently no embeddable-checkout product requirement, so
        // frame-ancestors is 'none' rather than an allow-list.
        source: "/:path*",
        headers: [
          { key: "X-Frame-Options", value: "DENY" },
          {
            key: "Content-Security-Policy",
            value: "frame-ancestors 'none'",
          },
          { key: "X-Content-Type-Options", value: "nosniff" },
          {
            key: "Referrer-Policy",
            value: "strict-origin-when-cross-origin",
          },
        ],
      },
    ];
  },
};

export default nextConfig;
