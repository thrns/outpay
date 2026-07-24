# Security Audit — Solution Tasks

Implementation task list derived from `security-audit.md`. Each task is scoped to be picked up independently later. Ordered by priority. Check off as completed.

**Status:** Tasks 1, 3, 4, 5, 7, and 8 are implemented, tested (typecheck, full `bun run test` suite, `bun run lint`, a real `docker build`/`docker run` smoke test, and a zero-secret `bun run build` verification), and sitting as uncommitted local changes — nothing has been committed, pushed, or deployed. Tasks 2, 6, and 9 require live production/Railway actions (secret rotation, a production DB query, a backup-restore drill) and are intentionally left for explicit human sign-off; see the notes under each.

---

## Task 1 — Stop baking secrets into the Docker image (SEC-001, SEC-006)

**Priority:** Immediate
**Files:** `Dockerfile`, `src/lib/auth/server.ts` (and any other module with eager secret-dependent init)

**Problem:** `Dockerfile` declares 40 `ARG`s (including `DATABASE_URL`, `BETTER_AUTH_SECRET`, `ALCHEMY_WEBHOOK_SIGNING_KEY`, `MERCHANT_WEBHOOK_SECRET_ENCRYPTION_KEY`, AWS keys, `RESEND_API_KEY`) and re-exports them as `ENV` before `bun run build`, in a single-stage image. Railway forwards service variables as build args, so real production secrets end up baked into the shipped image's layers and `Config.Env` — recoverable by anyone with registry/image access, independent of any app-level compromise.

### Steps

- [x] **1a. Find out why the build currently needs real secrets.**
  Run `bun run build` locally with no env vars set and see what throws. Prime suspect: `src/lib/auth/server.ts` opens a `Pool` and throws (`if (!AUTH_SECRET) throw ...`) at **module load time**, and if any statically-prerendered page/route imports this module transitively, Next.js's build step will execute it.
  ```bash
  env -i PATH="$PATH" HOME="$HOME" bun run build
  ```
  Note every variable that causes a failure.

- [x] **1b. Make secret-dependent initialization lazy.**
  Done in `src/lib/auth/index.ts` (`getAuth()`/`buildAuth()`), `src/lib/providers/alchemy.ts` (`getAlchemyConfig()`), `src/lib/providers/chainstack.ts` (`getChainstackConfig()`), and `src/lib/storage/tigris.ts` (`getTigrisConfig()`/`getTigrisBucketName()`). Also had to fix `src/lib/auth/server.ts`'s `getServerSession()` to call Next's `headers()` *before* `getAuth()`, and the `/api/auth/[...all]` route handler to resolve Better Auth's handlers lazily per-request instead of at module scope — both were needed so Next's build-time prerender pass bails to dynamic rendering instead of hitting a real throw.
  In `src/lib/auth/server.ts`, wrap `AUTH_SECRET` validation, `authPool` construction, and the `betterAuth({...})` call in a lazily-initialized singleton (e.g. a `getAuth()` function with a module-level cache) instead of executing at import time. Same treatment for any other module identified in 1a (e.g. `src/lib/providers/alchemy.ts`'s top-level `if (!ALCHEMY_BASE_RPC_URL) throw` — check whether this is reached during build too).
  ```ts
  let _auth: ReturnType<typeof betterAuth> | undefined;
  export function getAuth() {
    if (_auth) return _auth;
    const AUTH_SECRET = process.env.BETTER_AUTH_SECRET?.trim();
    if (!AUTH_SECRET) throw new Error("BETTER_AUTH_SECRET is missing.");
    // ... build authPool, authDatabase, betterAuth(...) here ...
    _auth = betterAuth({ /* ... */ });
    return _auth;
  }
  ```
  Update all call sites (`export const auth = ...` consumers) to call `getAuth()` instead of importing a pre-built `auth` constant. Search: `grep -rn "from \"@/lib/auth\"" src/`.

- [x] **1c. Confirm the build succeeds with zero secrets set.** Verified: `bun run build` exits 0 with `.env`/`.env.local` moved aside and `env -i`.

- [x] **1d. Rewrite `Dockerfile` as a multi-stage build with no secret ARGs.**
  Implemented with one adjustment: `oven/bun:1.3.14` already ships a non-root `bun` user (uid/gid 1000), so the Dockerfile reuses it via `USER bun` instead of provisioning a new `outpay` user (the base image has no `addgroup`/`adduser`). The runner stage also does its own `bun install --frozen-lockfile --production --ignore-scripts` rather than copying the builder's `node_modules`, so devDependencies (vitest, playwright, tailwindcss, biome, typescript) never ship in the production image — directly closing SEC-006 rather than just moving it.
  ```dockerfile
  # syntax=docker/dockerfile:1

  FROM oven/bun:1.3.14 AS builder
  WORKDIR /app
  COPY package.json bun.lock ./
  RUN bun install --frozen-lockfile --ignore-scripts
  COPY . .
  RUN bun run build

  FROM oven/bun:1.3.14 AS runner
  WORKDIR /app
  ENV NODE_ENV=production
  RUN addgroup --system --gid 1001 outpay && \
      adduser --system --uid 1001 outpay
  COPY --from=builder --chown=outpay:outpay /app/.next ./.next
  COPY --from=builder --chown=outpay:outpay /app/node_modules ./node_modules
  COPY --from=builder --chown=outpay:outpay /app/package.json ./package.json
  COPY --from=builder --chown=outpay:outpay /app/public ./public
  USER outpay
  CMD ["bun", "run", "start"]
  ```
  Remove every `ARG`/`ENV` pair for secret-shaped variables (`DATABASE_URL`, `BETTER_AUTH_SECRET`, `ALCHEMY_*`, `CHAINSTACK_*`, `MERCHANT_WEBHOOK_SECRET_ENCRYPTION_KEY`, `AWS_*`, `RESEND_API_KEY`, `PGPASSWORD`, `POSTGRES_PASSWORD`, etc.). Non-secret build-tuning values only, if any remain necessary, may stay as `ARG` in the `builder` stage — confirm each one individually.
  This also resolves **SEC-006** (single-stage image with full source/devDependencies) and adds a non-root `USER` (Hardening Backlog item).

- [x] **1e. Verify no secrets remain in the built image.** Built locally with zero `--build-arg` flags; `docker history --no-trunc` and `docker inspect --format='{{.Config.Env}}'` both confirmed clean (only `PATH`, `BUN_RUNTIME_TRANSPILER_CACHE_PATH`, `BUN_INSTALL_BIN`, `NODE_ENV`).

- [x] **1f. Confirm the rebuilt image still runs correctly.** Ran the image against a local test Postgres with only placeholder/test secrets injected via `docker run -e`: `outpay-web`'s `/api/health` returned `200 {"status":"ok"}`, and `bun run worker:payments` logged `"Payment listener worker started"` and began its normal queue-connection retry loop.

- [x] **1g. Add a CI guard so this can't regress.** Added a `docker build` + secret-scan step to `.github/workflows/ci.yml`; verified locally that the check passes on the fixed image and correctly fails against a deliberately reintroduced `ENV DATABASE_URL=...` (negative test).

---

## Task 2 — Rotate every secret that may have been baked into a prior image (SEC-001 follow-up)

**Priority:** Immediate, in parallel with Task 1
**Owner:** Platform/infra (needs Railway dashboard access)

**Status: not started — requires explicit human sign-off.** This is a live production payment platform (`outpay.tech`, Railway project `harmonious-celebration`). Rotating these secrets invalidates live sessions, can silently stop payment processing if `ALCHEMY_WEBHOOK_SIGNING_KEY` and Alchemy's dashboard fall out of sync, and `MERCHANT_WEBHOOK_SECRET_ENCRYPTION_KEY` needs a real data migration against the production database. None of this should be triggered without the operator present to watch it land. A full runbook is now written at [`docs/runbooks/secret-rotation.md`](docs/runbooks/secret-rotation.md) (Task 8) — use it when ready to execute this task.

- [ ] Rotate `BETTER_AUTH_SECRET`.
  - Note: rotating this invalidates all existing Better Auth sessions — plan for a forced re-login. Confirm whether Better Auth needs any DB cleanup on rotation (check Better Auth docs for session-secret rotation guidance).
- [ ] Rotate `ALCHEMY_WEBHOOK_SIGNING_KEY` — update in both the app's env var **and** Alchemy's dashboard webhook config (`ALCHEMY_NOTIFY_WEBHOOK_ID`) so they match; a mismatch will cause all webhook signature verification to fail closed (safe failure mode, but will silently stop processing payments until fixed — deploy this rotation carefully, ideally with an alert on `ALCHEMY_SIGNATURE_INVALID` spikes).
- [ ] Rotate `MERCHANT_WEBHOOK_SECRET_ENCRYPTION_KEY`. **This requires a data migration, not just a config change:**
  - [ ] Write a one-off script that: connects with the OLD key, calls `decryptWebhookSigningSecret` on every `webhook_endpoints.signing_secret_encrypted` row, re-encrypts each with the NEW key via `encryptWebhookSigningSecret`, and writes it back — inside a transaction, with a dry-run mode first (list affected rows without writing).
  - [ ] Run the dry run, review row count, then run for real during a maintenance window.
  - [ ] Deploy the new key to all four Railway services (web + all 3 workers) atomically — a partial rollout will cause `decryptWebhookSigningSecret` failures on whichever service still has the old key.
- [ ] Rotate the Postgres password (`DATABASE_URL`/`PGPASSWORD`/`POSTGRES_PASSWORD`) via Railway's Postgres add-on credential rotation, then update the `DATABASE_URL` reference variable on all four services.
- [ ] Rotate `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` (Tigris) via the storage console.
- [ ] Rotate `RESEND_API_KEY` via the Resend dashboard.
- [ ] After all rotations, check Railway's build/image retention settings and purge old image history if the platform allows it, since old images retain the pre-rotation secret values regardless of rotation.
- [ ] Document this rotation as a runbook (see Task 8) so it's repeatable.

---

## Task 3 — Add clickjacking / frame-ancestors protection (SEC-002)

**Priority:** Within 72 hours
**Files:** `next.config.ts`

- [x] Add global security headers via Next.js's `headers()` config: implemented as written below and verified against the real `headers.md` doc in `node_modules/next/dist/docs/` (config shape unchanged in this Next.js version). Confirmed live with `curl -I` against a local `bun run start` that all four headers are present on the homepage (and therefore on every path via `source: "/:path*"`).
  ```ts
  // next.config.ts
  import type { NextConfig } from "next";

  const nextConfig: NextConfig = {
    reactCompiler: true,
    async headers() {
      return [
        {
          source: "/:path*",
          headers: [
            { key: "X-Frame-Options", value: "DENY" },
            { key: "Content-Security-Policy", value: "frame-ancestors 'none'" },
            { key: "X-Content-Type-Options", value: "nosniff" },
            { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
          ],
        },
      ];
    },
  };

  export default nextConfig;
  ```
- [x] Verify `node_modules/next/dist/docs/` for this project's actual `headers()` API shape before implementing — confirmed `01-app/03-api-reference/05-config/01-next-config-js/headers.md` matches the standard `{source, headers: [{key, value}]}` shape used below.
- [ ] If an embeddable-checkout product feature is planned, use a scoped `frame-ancestors https://merchant-domain.example` allow-list per verified merchant domain instead of `'none'` — check with product before hard-coding `'none'` if this is on the roadmap. *(Left as `'none'` — no such product requirement exists today; revisit if one is added.)*
- [ ] Add a Playwright test asserting these headers are present on `/checkout/[id]`, `/dashboard`, and `/admin` routes. *(Not done — the repo's Playwright suite (`e2e/`) needs a running dev server and wasn't exercised in this pass; header presence was instead confirmed directly via `curl` against a production build. Worth adding as a follow-up regression test.)*
- [x] Verify manually: confirmed via `curl -I` against a local production build that `X-Frame-Options`, `Content-Security-Policy: frame-ancestors 'none'`, `X-Content-Type-Options`, and `Referrer-Policy` are all present.

---

## Task 4 — Consolidate client-IP resolution (SEC-003)

**Priority:** Within 1 week
**Files:** `src/lib/security/rate-limit.ts`, `src/lib/auth/server.ts`, `src/app/api/internal/provider-webhooks/alchemy/route.ts`

- [x] Create one shared helper, e.g. `src/lib/security/client-ip.ts`: implemented, trusting `x-real-ip` first, then `cf-connecting-ip`, then the first hop of `x-forwarded-for` (an extra fallback beyond the original sketch below, kept from the prior implementations for any future Cloudflare-fronted deployment).
  ```ts
  /**
   * Resolves the caller's IP, trusting X-Real-IP first per Railway's
   * documented edge behavior (DEPLOYMENT.md); X-Forwarded-For is only used
   * as a fallback for local reverse-proxy deployments and is attacker-
   * influenceable if the app is ever exposed directly.
   */
  export function getClientIp(request: Request): string {
    const realIp = request.headers.get("x-real-ip")?.trim();
    if (realIp) return realIp;

    const forwardedFor = request.headers.get("x-forwarded-for");
    const firstForwardedIp = forwardedFor?.split(",")[0]?.trim();
    if (firstForwardedIp) return firstForwardedIp;

    return request.headers.get("cf-connecting-ip")?.trim() || "unknown";
  }
  ```
- [x] Replace the local `getClientIp` in `src/lib/security/rate-limit.ts` with an import from the new shared module — done via re-export so the 7 existing call sites that import `getClientIp` from `@/lib/security/rate-limit` keep working unchanged.
- [x] Replace `readSourceIp` in `src/app/api/internal/provider-webhooks/alchemy/route.ts` with the shared helper.
- [x] `BETTER_AUTH_IP_ADDRESS_HEADERS` (this actually lives in `src/lib/auth/index.ts`, not `server.ts`) already used the correct `x-real-ip`-first order — added a comment cross-referencing the shared helper instead of changing behavior.
- [x] Added `test/security/client-ip.test.ts` (5 cases: x-real-ip precedence, cf-connecting-ip fallback, x-forwarded-for fallback, no-header case, blank x-real-ip header). All pass.

---

## Task 5 — Add magic-byte validation to logo uploads (SEC-004)

**Priority:** Within 1 month (defense-in-depth; not urgent — already mitigated by serving-side CSP)
**Files:** `src/lib/storage/logo-policy.ts`, `src/lib/dashboard/server.ts` (`uploadStoreLogo`)

- [x] Add a byte-signature check alongside the existing `Content-Type` allow-list: implemented as `matchesDeclaredLogoSignature` in `src/lib/storage/logo-policy.ts` (kept in the same dependency-free module as the content-type check, per its existing design note). Function name differs slightly from the sketch below (`matchesDeclaredLogoSignature` vs. `matchesDeclaredImageSignature`) to match the module's existing `*Logo*` naming.
  ```ts
  // src/lib/storage/logo-policy.ts
  const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47]);
  const JPEG_SIGNATURE = Buffer.from([0xff, 0xd8, 0xff]);
  const WEBP_RIFF = Buffer.from("RIFF", "ascii");
  const WEBP_TAG = Buffer.from("WEBP", "ascii");

  export function matchesDeclaredImageSignature(
    buffer: Buffer,
    contentType: string,
  ): boolean {
    if (contentType === "image/png") {
      return buffer.subarray(0, 4).equals(PNG_SIGNATURE);
    }
    if (contentType === "image/jpeg") {
      return buffer.subarray(0, 3).equals(JPEG_SIGNATURE);
    }
    if (contentType === "image/webp") {
      return (
        buffer.subarray(0, 4).equals(WEBP_RIFF) &&
        buffer.subarray(8, 12).equals(WEBP_TAG)
      );
    }
    return false;
  }
  ```
- [x] Called in `uploadStoreLogo` (`src/lib/dashboard/server.ts`) immediately after the existing `isAllowedLogoContentType` check, with its own distinct error message ("does not match its declared image type").
- [x] Added unit tests to `test/storage/logo-security.test.ts`: valid PNG/JPEG/WebP bytes accepted; non-image bytes rejected for every content type; cross-type mismatches rejected (e.g. real JPEG bytes declared as `image/png`); an out-of-allow-list content type rejected even with a matching signature. All pass.

---

## Task 6 — Sunset the legacy API key format (SEC-005)

**Priority:** Within 1 month
**Files:** `src/lib/auth/api-key.ts`

**Status: not started — first step requires a production database query.** This is a live merchant-facing platform; querying `api_keys` in production and any subsequent merchant notification/rotation-deadline decision should be done by the operator, not run unilaterally.

- [ ] Query production for any `api_keys` rows still using the legacy `outpay_<env>_...` prefix pattern (`key_prefix` not matching `ck_%`).
- [ ] If any active legacy keys exist: notify the affected merchant(s) with a rotation deadline and instructions to generate a new `ck_<env>_...` key via the dashboard.
- [ ] Set a fixed removal date. After that date and confirming zero active legacy keys:
  - [ ] Remove the `legacyFormatMatch` branch from `parseApiKeyToken` in `src/lib/auth/api-key.ts`.
  - [ ] Add a migration or admin script to revoke (not delete — preserve audit trail) any remaining legacy-format keys.
- [ ] Until removal, no code change is required — this is a communication/product task, not a vulnerability fix.

---

## Task 7 — Close CI/build hygiene gaps (Hardening Backlog)

**Priority:** Within 1 week – 1 month
**Files:** `.github/workflows/ci.yml`

- [x] Added `--ignore-scripts` to CI's `bun install` step. Not independently re-verified by pushing to GitHub Actions in this pass (no push was made — see repo-wide status note at the top); the equivalent local command (`bun install --frozen-lockfile --ignore-scripts`) is exercised by every local build/test run done in this session with no failures, which is a strong signal but not a substitute for an actual CI run.
- [x] Pinned `actions/checkout` and `oven-sh/setup-bun` to their current commit SHAs (resolved via `git ls-remote`, with the version in a trailing comment), and added the Docker secret-scan guard from Task 1g in the same file.

---

## Task 8 — Document a secret-rotation runbook (Hardening Backlog)

**Priority:** Within 1 month
**Files:** New — e.g. `docs/runbooks/secret-rotation.md`

- [x] Written at [`docs/runbooks/secret-rotation.md`](docs/runbooks/secret-rotation.md): per-secret sections for `BETTER_AUTH_SECRET`, `ALCHEMY_WEBHOOK_SIGNING_KEY`, `MERCHANT_WEBHOOK_SECRET_ENCRYPTION_KEY` (with the dry-run re-encryption migration spelled out), the Postgres password, Tigris/AWS keys, and `RESEND_API_KEY` — each with blast radius, which of the four services need it, and a verification step.
- [x] Cross-linked from `DEPLOYMENT.md`'s "Variables" section.

---

## Task 9 — Complete the `DEPLOYMENT.md` backup/restore verification record

**Priority:** Within 1 month (pre-launch prerequisite per the doc's own "T-48" note)
**Files:** `DEPLOYMENT.md`

**Status: not started — this is an operational task that needs a human with Railway Admin/Owner access.** There is no CLI-safe way to perform or verify a production backup/PITR restore drill; it requires dashboard access and judgment calls (choosing a safe restore point, confirming no data was copied to an unauthorized environment) that shouldn't be automated.

- [ ] An authorized Railway project Admin/Owner performs the scratch-restore drill already fully specified in `DEPLOYMENT.md`'s "Database backup and restore" section (steps already written — this is an operational task, not a code task).
- [ ] Fill in the "Verification record" table with real dashboard values (backup mode, schedule, restore-point timestamps, measured restore duration, operator, evidence location).
- [ ] Repeat quarterly per the doc's existing schedule.

---

## Suggested implementation order

1. Task 1 (Dockerfile/multi-stage rebuild) — blocks nothing else, start immediately.
2. Task 2 (secret rotation) — sequence *after* Task 1's rebuilt image is verified working (1f), so rotation happens against the fixed build, not the vulnerable one.
3. Task 3 (security headers) — independent, can run in parallel with 1/2.
4. Task 4 (shared IP helper) — independent, small.
5. Task 7 (CI hygiene) — independent, small.
6. Task 5, 6, 8, 9 — lower urgency, schedule within the month.
