/**
 * Regression tests for logo upload and public asset access policy.
 */

import { describe, expect, it, mock } from "bun:test";
import {
  getStoreLogoObject,
  type StoreLogoObjectDependencies,
} from "@/lib/dashboard/server";
import {
  ALLOWED_LOGO_CONTENT_TYPES,
  isAllowedLogoContentType,
  matchesDeclaredLogoSignature,
} from "@/lib/storage/logo-policy";

const PNG_BYTES = Uint8Array.of(
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0,
);
const JPEG_BYTES = Uint8Array.of(0xff, 0xd8, 0xff, 0xe0, 0, 0, 0);
const WEBP_BYTES = Uint8Array.of(
  0x52,
  0x49,
  0x46,
  0x46, // "RIFF"
  0,
  0,
  0,
  0, // chunk size (unused by the check)
  0x57,
  0x45,
  0x42,
  0x50, // "WEBP"
);
const TEXT_BYTES = Uint8Array.from(
  Buffer.from("<script>alert(1)</script>", "utf8"),
);

describe("logo security policy", () => {
  it("rejects SVG uploads while allowing supported raster images", () => {
    const maliciousSvg = new File(
      ["<svg><script>alert(1)</script></svg>"],
      "logo.svg",
      { type: "image/svg+xml" },
    );

    expect(isAllowedLogoContentType(maliciousSvg.type)).toBe(false);
    expect(ALLOWED_LOGO_CONTENT_TYPES.has("image/svg+xml")).toBe(false);
    expect(isAllowedLogoContentType("image/png")).toBe(true);
  });

  it("accepts genuine PNG, JPEG, and WebP bytes for their matching content type", () => {
    expect(matchesDeclaredLogoSignature(PNG_BYTES, "image/png")).toBe(true);
    expect(matchesDeclaredLogoSignature(JPEG_BYTES, "image/jpeg")).toBe(true);
    expect(matchesDeclaredLogoSignature(WEBP_BYTES, "image/webp")).toBe(true);
  });

  it("rejects a file whose bytes do not match its declared content type", () => {
    expect(matchesDeclaredLogoSignature(TEXT_BYTES, "image/png")).toBe(false);
    expect(matchesDeclaredLogoSignature(TEXT_BYTES, "image/jpeg")).toBe(false);
    expect(matchesDeclaredLogoSignature(TEXT_BYTES, "image/webp")).toBe(false);
    // Cross-type mismatches must also be rejected, not just non-image bytes.
    expect(matchesDeclaredLogoSignature(JPEG_BYTES, "image/png")).toBe(false);
    expect(matchesDeclaredLogoSignature(PNG_BYTES, "image/webp")).toBe(false);
  });

  it("rejects content types outside the allow-list even with a plausible signature", () => {
    expect(matchesDeclaredLogoSignature(PNG_BYTES, "image/svg+xml")).toBe(
      false,
    );
  });

  it("does not fetch an orphaned asset when it is not the current merchant logo", async () => {
    const getObject = mock(async () => ({
      buffer: new Uint8Array([1, 2, 3]),
      contentType: "image/png",
    }));
    const sql = mock(async () => []);

    const dependencies = {
      connectToDatabase: async () => ({
        release: async () => undefined,
        sql,
      }),
      getObject,
    } as unknown as StoreLogoObjectDependencies;

    const result = await getStoreLogoObject(
      "11111111-1111-4111-8111-111111111111",
      dependencies,
    );

    expect(result).toBeNull();
    expect(getObject).not.toHaveBeenCalled();
    expect(sql).toHaveBeenCalledTimes(1);
    expect(String(sql.mock.calls[0]?.[0])).toContain("join merchants");
    expect(String(sql.mock.calls[0]?.[0])).toContain("m.status = 'active'");
    expect(String(sql.mock.calls[0]?.[0])).toContain("fa.mime_type in");
  });
});
