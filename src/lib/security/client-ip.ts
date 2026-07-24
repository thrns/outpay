/**
 * Shared client-IP resolution for rate limiting and request logging.
 *
 * Centralized so every call site uses the same trust order instead of each
 * maintaining a slightly different (and previously inconsistent) header
 * priority list.
 */

/**
 * Resolves the caller's IP address from trusted proxy headers.
 *
 * Trusts `X-Real-IP` first: Railway's public edge is documented
 * (`DEPLOYMENT.md`) to forward the client address in this header, and it is
 * a single value that a client cannot widen into a spoofable list the way
 * `X-Forwarded-For` can be. `CF-Connecting-IP` is checked next for any
 * deployment fronted by Cloudflare. `X-Forwarded-For` (first hop only) is
 * the last, least-trusted fallback for local/reverse-proxy development,
 * since intermediate or absent proxies can allow a client to set it
 * directly.
 *
 * This value is used for rate-limit bucketing and diagnostic logging only;
 * it is never used for an authorization or authentication decision.
 *
 * Parameters:
 * - request: Incoming request carrying proxy headers.
 *
 * Returns:
 * - Best-effort client IP, or `"unknown"` when no header is present.
 */
export function getClientIp(request: Request): string {
  const realIp = request.headers.get("x-real-ip")?.trim();

  if (realIp) {
    return realIp;
  }

  const cfConnectingIp = request.headers.get("cf-connecting-ip")?.trim();

  if (cfConnectingIp) {
    return cfConnectingIp;
  }

  const forwardedFor = request.headers.get("x-forwarded-for");
  const firstForwardedIp = forwardedFor?.split(",")[0]?.trim();

  return firstForwardedIp || "unknown";
}
