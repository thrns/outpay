/**
 * Defines the content-type policy for merchant logo uploads.
 *
 * This module is dependency-free so upload validation can be tested without
 * initializing the object-storage client or requiring runtime credentials.
 */

export const ALLOWED_LOGO_CONTENT_TYPES = new Set([
  "image/png",
  "image/jpeg",
  "image/webp",
]);

/**
 * Checks whether a browser-provided logo MIME type is safe for storage and
 * public raster-image serving.
 *
 * Parameters:
 * - contentType: MIME type supplied by the uploaded `File`.
 *
 * Returns:
 * - `true` for supported raster image types; `false` for SVG and all other
 *   types, including missing or spoofed values.
 */
export function isAllowedLogoContentType(contentType: string): boolean {
  return ALLOWED_LOGO_CONTENT_TYPES.has(contentType);
}

const PNG_SIGNATURE = Uint8Array.of(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a);
const JPEG_SIGNATURE = Uint8Array.of(0xff, 0xd8, 0xff);
const WEBP_RIFF_TAG = Uint8Array.of(0x52, 0x49, 0x46, 0x46); // "RIFF"
const WEBP_FORMAT_TAG = Uint8Array.of(0x57, 0x45, 0x42, 0x50); // "WEBP"

/**
 * Checks whether `buffer` starts with the given byte sequence.
 *
 * Parameters:
 * - buffer: Candidate file bytes.
 * - signature: Expected leading bytes.
 * - offset: Position in `buffer` the signature must start at.
 *
 * Returns:
 * - `true` when `buffer` is long enough and matches byte-for-byte.
 */
function startsWith(
  buffer: Uint8Array,
  signature: Uint8Array,
  offset = 0,
): boolean {
  if (buffer.byteLength < offset + signature.byteLength) {
    return false;
  }

  for (let index = 0; index < signature.byteLength; index += 1) {
    if (buffer[offset + index] !== signature[index]) {
      return false;
    }
  }

  return true;
}

/**
 * Verifies that a file's actual leading bytes match the file signature
 * expected for its declared, already-allow-listed content type. This is a
 * defense-in-depth check against a spoofed `Content-Type` header: the
 * public logo-serving route already applies a strict `script-src 'none'`
 * CSP that prevents any uploaded file from executing as script regardless
 * of this check, but rejecting mismatched files at upload time avoids
 * storing misleading content under an image content type at all.
 *
 * Parameters:
 * - buffer: Raw uploaded file bytes.
 * - contentType: Declared MIME type, expected to already be one of
 *   `ALLOWED_LOGO_CONTENT_TYPES`.
 *
 * Returns:
 * - `true` when the byte signature matches the declared content type;
 *   `false` otherwise, including for content types outside the allow-list.
 */
export function matchesDeclaredLogoSignature(
  buffer: Uint8Array,
  contentType: string,
): boolean {
  switch (contentType) {
    case "image/png":
      return startsWith(buffer, PNG_SIGNATURE);
    case "image/jpeg":
      return startsWith(buffer, JPEG_SIGNATURE);
    case "image/webp":
      return (
        startsWith(buffer, WEBP_RIFF_TAG) &&
        startsWith(buffer, WEBP_FORMAT_TAG, 8)
      );
    default:
      return false;
  }
}
