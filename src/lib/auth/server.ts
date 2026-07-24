/**
 * Request-scoped Better Auth helpers for Server Components and server-side
 * data loaders.
 */

import { headers } from "next/headers";
import { getAuth } from "@/lib/auth";

/**
 * Returns the current Better Auth session for the active request.
 *
 * Returns:
 * - Session and user payload when the request carries a valid auth cookie.
 * - `null` when the request is unauthenticated.
 */
export async function getServerSession() {
  // Await headers() first: it's the dynamic API that signals to Next.js
  // that this render can't be statically prerendered. Calling getAuth()
  // (which throws if BETTER_AUTH_SECRET is unset) before that signal fires
  // would surface as a real build failure during static-shell generation
  // instead of a clean bail-out to dynamic rendering.
  const requestHeaders = await headers();

  return getAuth().api.getSession({
    headers: requestHeaders,
  });
}
