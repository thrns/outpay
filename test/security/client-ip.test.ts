/**
 * Regression tests for the shared client-IP resolution helper's header
 * trust order.
 */

import { describe, expect, it } from "bun:test";
import { getClientIp } from "@/lib/security/client-ip";

function requestWithHeaders(headers: Record<string, string>): Request {
  return new Request("https://outpay.tech/api/example", { headers });
}

describe("getClientIp", () => {
  it("trusts x-real-ip over x-forwarded-for and cf-connecting-ip", () => {
    const request = requestWithHeaders({
      "cf-connecting-ip": "198.51.100.20",
      "x-forwarded-for": "203.0.113.10, 10.0.0.1",
      "x-real-ip": "203.0.113.99",
    });

    expect(getClientIp(request)).toBe("203.0.113.99");
  });

  it("falls back to cf-connecting-ip when x-real-ip is absent", () => {
    const request = requestWithHeaders({
      "cf-connecting-ip": "198.51.100.20",
      "x-forwarded-for": "203.0.113.10",
    });

    expect(getClientIp(request)).toBe("198.51.100.20");
  });

  it("falls back to the first x-forwarded-for hop when no other header is present", () => {
    const request = requestWithHeaders({
      "x-forwarded-for": "203.0.113.10, 10.0.0.1",
    });

    expect(getClientIp(request)).toBe("203.0.113.10");
  });

  it("returns unknown when no proxy headers are present", () => {
    const request = requestWithHeaders({});

    expect(getClientIp(request)).toBe("unknown");
  });

  it("ignores an empty x-real-ip header and falls back", () => {
    const request = requestWithHeaders({
      "x-forwarded-for": "203.0.113.10",
      "x-real-ip": "   ",
    });

    expect(getClientIp(request)).toBe("203.0.113.10");
  });
});
