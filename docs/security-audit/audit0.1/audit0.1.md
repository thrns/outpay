# Security Audit Report

## Document Control

| Field | Value |
| --- | --- |
| Target | Outpay (non-custodial USDC-on-Base checkout platform) — `/Users/tp/Desktop/Adelecte/outpay` |
| Audit type | Full repository-wide static security assessment (source inspection, no dynamic/production testing) |
| Audit date | 2026-07-22 / 2026-07-23 |
| Branch reviewed | `main` @ `83662a3` (working tree clean, no pending diff) |
| Reviewer | AI security review (Claude, adversarial code-review methodology) |
| Report version | 1.0 |
| Classification | Internal — contains no live secret values (all examples redacted/placeholder) |

---

## Executive Summary

Outpay is a non-custodial USDC-on-Base checkout platform: merchants create checkout links, customers pay directly to a merchant-owned wallet, and the platform verifies payment on-chain via Alchemy (primary) and Chainstack (secondary) before notifying merchants with signed webhooks. The codebase (Next.js 16 / Bun / Postgres / Redis+BullMQ, ~39.6k lines of TypeScript across ~259 files, 34 SQL migrations) was reviewed end-to-end: authentication, tenant-scoped authorization, the payment-matching and reconciliation pipeline, webhook signing/verification, secret encryption, file upload handling, database access patterns, container/deployment configuration, CI, and dependency posture.

**Overall finding: this is an unusually security-conscious codebase.** Every high-value control sampled — Better Auth session/cookie configuration, merchant-scoped authorization (`getMerchantContext`), the API-key authentication path (timing-safe comparison, hashed storage, scope enforcement), the Alchemy webhook HMAC verification, AES-256-GCM webhook-secret encryption, the wallet-ownership signature-proof flow (replay-windowed, EIP-55 checksum validated), the payment-matching engine (exact chain/token/recipient/amount/confirmation checks with BigInt arithmetic and unique-constraint-backed idempotency), and the destructive `db:clear` script's production guardrails — was implemented correctly and defensively. No injection vulnerabilities, authentication bypasses, or cross-tenant IDOR paths were found in the routes and libraries sampled.

Two concrete issues were confirmed that warrant remediation before or shortly after production launch:

- **SEC-001 (High)** — The shared `Dockerfile` declares every production secret (database password, `BETTER_AUTH_SECRET`, Alchemy/Chainstack keys, `MERCHANT_WEBHOOK_SECRET_ENCRYPTION_KEY`, AWS/Tigris credentials, Resend API key) as build `ARG`s that are written into the image as `ENV` instructions before `bun run build`. Combined with Railway's documented behavior of forwarding a service's configured variables as Docker build arguments, this bakes every production credential into the shipped image's layers and final `Config.Env` metadata — recoverable by anyone who can pull or inspect the image, independent of any application-level compromise, and not invalidated by later secret rotation of a previously-built image.
- **SEC-002 (Medium)** — No `X-Frame-Options` / `Content-Security-Policy: frame-ancestors` is set anywhere in the application except on the logo-asset route. The customer-facing payment page (`/checkout/[id]`, which renders the exact merchant wallet address, amount, and an "Open wallet" payment-initiation control) can be framed by a third-party site, enabling clickjacking-style UI-redress attacks against a payment flow.

No Critical findings (remote code execution, authentication bypass, or direct fund-theft primitive) were identified. A small number of Low/Informational items are documented for completeness and defense-in-depth.

This report also documents what was **not** independently verified — most importantly, live Railway/cloud configuration (network exposure, IAM scope, backup state) cannot be confirmed from a repository-only review, and three of five planned specialist research passes were cut short by background-agent infrastructure failures during this session; those areas were then covered directly by the lead reviewer, but a second independent pass is recommended before this report is treated as final sign-off. See **Limitations**.

---

## Overall Security Posture

**Strong.** The engineering team has clearly applied a security-first design to the money-moving core of the system: payment matching never trusts client- or webhook-supplied state without independent on-chain verification, all monetary values are integers/`BigInt` (no floating-point money math observed), idempotency is enforced at the database level (unique constraints on `tx_hash+log_index`, `provider+provider_event_id`, `merchant_id+idempotency_key`) rather than only in application logic, and authorization is centralized through one merchant-context resolver used consistently across dashboard and API routes. The two confirmed findings are infrastructure/hardening gaps, not core-logic flaws.

---

## Scope

**In scope and reviewed (source inspection):**
- Next.js application: all routes under `src/app/**` (marketing, dashboard, checkout, admin, API)
- Authentication/session: `src/lib/auth/**`, Better Auth configuration, `src/proxy.ts`
- Authorization: `src/lib/dashboard/server.ts`, `src/lib/admin/server.ts`, API-key auth (`src/lib/auth/api-key.ts`, `src/lib/api/public.ts`)
- Payment/webhook/blockchain pipeline: `src/lib/payments/**`, `src/lib/webhooks/**`, `src/lib/providers/**`, `src/app/api/internal/provider-webhooks/alchemy/route.ts`
- Workers: `workers/*.ts` (payment-listener, reconciler, webhook-dispatcher, provider-health, alerts), `src/lib/queues/**`
- Database: `db/migrations/**` (34 migrations), `src/lib/database/**`, `scripts/db/**`
- Storage: `src/lib/storage/**`, `src/app/api/store-logo/**`, `src/app/api/settings/store-logo/**`
- Frontend: XSS surface (`dangerouslySetInnerHTML` usage), `src/lib/legal/**` markdown rendering, `src/lib/email/**`
- Infrastructure: `Dockerfile`, `.dockerignore`, `docker-compose.test.yml`, `railway*.json`, `.github/workflows/ci.yml`
- Configuration/secrets hygiene: `.env.example`, `.gitignore`, git history for tracked secret-like files
- Dependencies: `package.json` / `bun.lock` — direct-dependency version review, targeted CVE research for the authentication library and framework

**Out of scope / not applicable to this repository:**
- Smart contracts / on-chain program code (none exists; architecture is explicitly non-custodial direct-wallet settlement — no `PaymentRouter` contract is deployed in this codebase)
- Kubernetes manifests, Terraform/IaC (none present — deployment is Railway config-as-code only)
- GraphQL (not used; REST only)
- Mobile clients (none)
- `remotion/` and `social-media/` directories — confirmed to be marketing/video-asset generation tooling, not part of the runtime application; reviewed only superficially (see Limitations)

---

## Exclusions

- Files under `node_modules/`, `.next/`, `test-results/`, `playwright-report/`, `tsconfig.tsbuildinfo` — build artifacts, not source.
- `design-system/` — directory permissions on disk (`drwx------`) prevented listing; not reviewed. See Limitations.
- Test-only code (`test/`, `e2e/`) was spot-checked for production-reachable helpers but not exhaustively audited line-by-line, per standard practice of focusing on production code paths.
- Full transitive-dependency CVE sweep (every package in `bun.lock`) was not performed; targeted research was done for the two highest-value direct dependencies (`better-auth`, `next`). See Appendix B.

---

## Methodology

1. **Architecture-first reconstruction**: read `ARCHITECTURE.md`, `DATABASE_SCHEMA.md`, `DEPLOYMENT.md`, `AGENTS.md`/`CLAUDE.md` to build an accurate model of trust boundaries, data flow, and intended controls before touching code.
2. **Adversarial source review**: manual, line-level reading of the highest-value trust boundaries — authentication, the central merchant-authorization resolver, API-key authentication, webhook signature verification and secret encryption, the payment-matching state machine, and destructive operational scripts — tracing each security-sensitive value from entry point to sink.
3. **Breadth pass**: representative sampling across all API route handlers, storage/upload handling, frontend XSS surface, infrastructure/CI files, and dependency manifests.
4. **External research**: targeted advisory lookups for `better-auth` and `next` against their exact locked versions in `bun.lock`, checking both patch-level applicability and whether the vulnerable code paths (plugins/features) are actually enabled in this codebase.
5. **Verification discipline**: every finding below is labeled with a confidence/verification status; nothing is reported as Confirmed without a direct code citation.

An initial attempt was made to parallelize this review across five specialist sub-agents (auth/authz, API/business-logic, webhooks/blockchain/workers, database/crypto/infra, frontend/dependencies). Three of the five encountered repeated background-execution infrastructure failures (stalls and dropped connections) during this session and were unable to deliver complete independent reports. The lead reviewer subsequently performed direct manual review of all five areas to compensate; the surviving partial agent output was consistent with, and is subsumed by, the lead reviewer's direct findings. This is disclosed for transparency and is discussed further under Limitations.

---

## Repository and Architecture Overview

Outpay is a Next.js 16 (Bun runtime) monorepo-style application with four deployable units sharing one Docker image and codebase, differentiated only by Railway start command:

| Component | Entry point | Public? |
| --- | --- | --- |
| `outpay-web` | `bun run start` (Next.js) | Yes — only service with a public domain |
| `outpay-payment-worker` | `workers/payment-listener.ts` | No |
| `outpay-reconciler` | `workers/reconciler.ts` | No |
| `outpay-webhook-worker` | `workers/webhook-dispatcher.ts` | No |
| Postgres / Redis | Railway managed add-ons | No (private networking only) |

**Payment flow**: a customer sends USDC on Base directly to the merchant's registered wallet. Alchemy's Address Activity webhook notifies the platform (`POST /api/internal/provider-webhooks/alchemy`); the payload is HMAC-verified, stored raw, and normalized events are pushed onto a BullMQ `chain-events` queue. The payment worker independently re-verifies the transfer (chain, exact USDC contract address, recipient, amount, confirmation depth) against the Alchemy/Chainstack-backed RPC provider router before ever marking a checkout `paid`. A reconciler independently re-scans recent and historical block ranges to recover any webhook that was missed, using the same matching logic. A webhook worker signs and delivers merchant notifications with retry/backoff.

**Multi-tenancy model**: `merchants` own `checkout_sessions`, `payment_intents`, `payments`, `wallet_addresses`, `api_keys`, and `webhook_endpoints`. `merchant_members` links `user_profiles` (backed by Better Auth's `user`/session tables) to merchants with a role (`owner`/`admin`/`developer`/etc.). A separate `admin_users` allow-list table grants access to the internal `/admin` operator console, independent of any merchant role.

**Authentication**: Better Auth (email/password + Google OAuth), with a compatibility layer mirroring Better Auth users into legacy `auth.users`/`user_profiles` tables that predate the Better Auth migration.

---

## Threat Model

**Assets requiring protection**
- Merchant payout-wallet configuration (redirecting this redirects all future customer payments)
- Merchant API keys and webhook signing secrets
- Platform infrastructure secrets (DB, RPC provider keys, object-storage credentials, encryption keys)
- Payment/checkout integrity (accurate `paid` determination; no forged "paid" state)
- Cross-tenant data isolation (one merchant must never read/mutate another merchant's checkouts, payments, wallets, or keys)
- Customer PII collected at checkout (email, metadata)

**Likely attacker profiles**
- Unauthenticated internet attacker probing public routes (`/checkout/[id]`, `/api/v1/*`, `/api/internal/provider-webhooks/alchemy`, `/api/public/*`, `/api/contact`)
- Authenticated merchant user attempting to access another merchant's data (horizontal privilege escalation / IDOR)
- Malicious or compromised third party attempting to forge an Alchemy webhook to fake a "paid" event
- Party with access to CI/CD or the container registry (build-artifact-level attacker) — directly relevant to SEC-001
- Malicious actor attempting to frame the payment page (clickjacking) — directly relevant to SEC-002

**Entry points**: public web/API routes, the Alchemy webhook intake endpoint, merchant-supplied webhook endpoints (outbound trust, not inbound), the object-storage upload path, and the build/deployment pipeline.

**Trust boundaries**: browser ↔ Next.js app; merchant backend ↔ `/api/v1/*` (API-key authenticated); Alchemy ↔ `/api/internal/provider-webhooks/alchemy` (HMAC authenticated); app/workers ↔ Postgres/Redis (private network only, per `DEPLOYMENT.md`); app/workers ↔ Alchemy/Chainstack RPC (outbound, fixed configured endpoints); build pipeline ↔ container registry (the SEC-001 boundary).

---

## Trust Boundaries

| Boundary | Mechanism | Verified |
| --- | --- | --- |
| Browser → dashboard pages | Cookie presence check in `proxy.ts` (optimistic) + `getServerSession()`/`getMerchantContext()` in every server function (authoritative) | Yes — dual-layer, authoritative check confirmed present on all sampled routes |
| Browser → dashboard/API mutations | `getMerchantContext()` derives `merchant_id` from session email only; every query scopes by that `merchant_id` | Yes, sampled extensively (checkouts, wallet, API keys, webhooks) |
| Merchant backend → `/api/v1/*` | Bearer API key, SHA-256 hashed + timing-safe compared, scope-checked, merchant ID derived from the key record (never from client input) | Yes |
| Admin operator → `/admin`, `/api/admin/*` | `requireAdmin()` — DB-backed `admin_users.is_active` check on every call, independent of merchant role | Yes |
| Alchemy → webhook intake | HMAC-SHA256 over raw body, timing-safe compare, invalid signatures rejected before any state mutation | Yes |
| App → merchant webhook endpoint | Outbound HMAC-SHA256 signing with timestamp; secret stored AES-256-GCM encrypted at rest | Yes |
| App/workers → Postgres/Redis | Private Railway networking (documented); parameterized queries throughout every sampled call site | Yes (code-level); network isolation is a Railway dashboard setting not independently verifiable from the repo — see Limitations |
| Build pipeline → container image | **Not enforced** — production secrets flow into image layers | **No — SEC-001** |
| Third-party site → payment page | **Not enforced** — no frame-ancestors/X-Frame-Options | **No — SEC-002** |

---

## Attack Surface Inventory

- **Public, unauthenticated HTTP**: `/`, `/pricing`, `/directory`, `/stores/[slug]`, `/checkout/[id]`, `/pay/*`, `/receipt/[id]`, `/legal/*`, `/company/contact`, `/login`, `/signup`, `/forgot`, `GET /api/health`, `POST /api/contact`, `GET /api/public/checkouts/[id]`, `GET /api/public/receipts/[id]`, `GET /api/public/stores`, `GET /api/store-logo/[assetId]`.
- **Provider-authenticated**: `POST /api/internal/provider-webhooks/alchemy` (HMAC).
- **API-key authenticated**: `POST/GET /api/v1/checkouts`, `GET /api/v1/checkouts/[id]`, `GET /api/v1/payments`.
- **Session-authenticated (merchant)**: `/dashboard/*`, `/checkouts/*`, `/payments/*`, `/settings/*`, `/onboarding/*`, `/developers/*`, and their backing `/api/checkouts`, `/api/payments`, `/api/settings/*`, `/api/developers/*`, `/api/dashboard/*`, `/api/onboarding` routes.
- **Session-authenticated (admin)**: `/admin/*`, `/api/admin/*`.
- **Outbound**: Alchemy RPC/Notify API, Chainstack RPC, Resend (email), Tigris/S3 (object storage), merchant-configured webhook URLs (outbound HTTP to arbitrary merchant-controlled hosts — see SEC/Informational notes on SSRF scoping below).
- **Build-time**: Docker build (`docker build --build-arg ...` as forwarded by Railway) — the SEC-001 surface.

---

## Data Flow and Sensitive Asset Inventory

| Asset | Where stored | Protection observed |
| --- | --- | --- |
| User password | Better Auth-managed table | Better Auth's standard hashing (not reimplemented in-app; no custom/home-grown hashing found) |
| API key secret | `api_keys.secret_hash` | SHA-256 hash, timing-safe compared, never stored/returned in plaintext after issuance |
| Merchant webhook signing secret | `webhook_endpoints` (encrypted column) | AES-256-GCM, random 96-bit IV per encryption, 128-bit auth tag validated on decrypt (`src/lib/webhooks/secrets.ts`) |
| Merchant payout wallet address | `wallet_addresses` | Change requires signature-based ownership proof (`viem` `recoverMessageAddress`) with a 5-minute replay window, EIP-55 checksum validation, and `owner`/`admin` role gate |
| Database password, RPC keys, encryption keys, AWS keys, Resend key | Environment variables at runtime | **Also baked into the built Docker image — SEC-001** |
| Customer checkout metadata / email | `checkout_sessions` | Server-validated (Zod), not rendered as raw HTML anywhere found |
| Merchant logo uploads | Tigris/S3 object storage | Content-type allow-list (PNG/JPEG/WebP only, SVG rejected), served with a hardened `Content-Security-Policy: script-src 'none'` + `X-Content-Type-Options: nosniff` |

---

## Risk Rating Methodology

Severity is assigned using a blend of CVSS 3.1 base scoring and contextual factors (reachability, blast radius, financial impact, and existing mitigations), consistent with the Critical/High/Medium/Low/Informational bands defined in the audit brief. CVSS vectors given below are audit-team estimates for context, not authoritative NVD entries (this is first-party code, not a published CVE).

---

## Findings Summary

| ID | Finding | Severity | CVSS | Confidence | Affected Component | Exploitability | Business Impact | Status |
| -- | ------- | -------: | ---: | ---------- | ------------------ | -------------- | ---------------- | ------ |
| SEC-001 | Production secrets baked into Docker image via build ARG→ENV | High | 8.1 | Confirmed | `Dockerfile` | Requires build-artifact/registry access | Full credential compromise (DB, AWS, RPC providers, webhook signing, auth secret) | Open |
| SEC-002 | Missing clickjacking protection on customer payment page | Medium | 4.3 | Confirmed | `src/app/checkout/[id]`, all pages (no global frame policy) | Requires victim to visit an attacker-controlled framing page | UI-redress against a payment-initiation flow | Open |
| SEC-003 | `getClientIp` prioritizes spoofable `X-Forwarded-For` over `X-Real-IP`, inconsistent with the documented/auth-layer trust order | Low | 3.1 | Confirmed | `src/lib/security/rate-limit.ts` | Requires direct exposure of the app (misconfiguration) or a permissive proxy | Per-IP rate-limit bucket manipulation only | Open |
| SEC-004 | Logo upload validates only client-declared `Content-Type`, not file signature | Informational | — | Confirmed | `src/lib/dashboard/server.ts` (`uploadStoreLogo`) | Mitigated by strict serving CSP on the asset route | Defense-in-depth gap only | Open |
| SEC-005 | Legacy `outpay_<env>_<hex>` API key format still accepted alongside current `ck_<env>_<prefix>_<secret>` format | Informational | — | Confirmed | `src/lib/auth/api-key.ts` | N/A — compatibility surface, not a bypass | Larger long-term attack surface / weaker prefix entropy for legacy keys | Open |
| SEC-006 | Single-stage Docker image ships full source tree and devDependencies into the production runtime image | Informational | — | Confirmed | `Dockerfile` | Compounds SEC-001's blast radius | Larger image attack surface, slower/less minimal supply chain | Open |

---

## Critical Findings

None identified.

---

## High-Severity Findings

### SEC-001 — Production secrets baked into the Docker image at build time

- **Severity**: High (CVSS 3.1 estimate: 8.1 — `AV:N/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:H`)
- **CWE**: CWE-522 (Insufficiently Protected Credentials), CWE-312 (Cleartext Storage of Sensitive Information)
- **OWASP**: A05:2021 – Security Misconfiguration / A02:2021 – Cryptographic Failures (secrets handling)
- **Confidence**: Confirmed (direct code inspection)
- **Affected components**: `Dockerfile` (repo root), all four Railway services built from it
- **Discovery method**: Manual review

**Root cause**

`Dockerfile:15-116` declares 40 `ARG`s — including every production secret the application uses — and immediately re-exports each as an `ENV` before the build step runs:

```dockerfile
ARG DATABASE_URL
ARG BETTER_AUTH_SECRET
ARG ALCHEMY_WEBHOOK_SIGNING_KEY
ARG MERCHANT_WEBHOOK_SECRET_ENCRYPTION_KEY
ARG AWS_SECRET_ACCESS_KEY
ARG RESEND_API_KEY
...
ENV DATABASE_URL=${DATABASE_URL}
ENV BETTER_AUTH_SECRET=${BETTER_AUTH_SECRET}
ENV ALCHEMY_WEBHOOK_SIGNING_KEY=${ALCHEMY_WEBHOOK_SIGNING_KEY}
ENV MERCHANT_WEBHOOK_SECRET_ENCRYPTION_KEY=${MERCHANT_WEBHOOK_SECRET_ENCRYPTION_KEY}
ENV AWS_SECRET_ACCESS_KEY=${AWS_SECRET_ACCESS_KEY}
ENV RESEND_API_KEY=${RESEND_API_KEY}
...
RUN bun run build
ENV NODE_ENV=production
CMD ["bun", "run", "start"]
```

This is a single-stage build (`FROM oven/bun:1.3.14` → build → run in the same stage), so these `ENV` values are not confined to a discarded intermediate layer — they are present in the final, shipped runtime image's configuration (`docker inspect <image> --format='{{.Config.Env}}'` would list them in plaintext) and in the image's layer history (`docker history --no-trunc <image>`).

`DEPLOYMENT.md` (repository root) instructs the operator to set exactly these variables — `DATABASE_URL`, `BETTER_AUTH_SECRET`, `ALCHEMY_WEBHOOK_SIGNING_KEY`, `MERCHANT_WEBHOOK_SECRET_ENCRYPTION_KEY`, `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`, `RESEND_API_KEY`, etc. — as Railway service variables on `outpay-web`. Railway's documented Dockerfile-build behavior automatically forwards a service's configured environment variables as Docker build arguments. Because the `Dockerfile` declares matching `ARG` names, every one of those real production secrets is captured into the built image the moment the operator follows `DEPLOYMENT.md` as written.

**Why this matters beyond "it's just an env var"**: this is materially different from (and worse than) a secret only being present in the running container's process environment. Runtime-only secrets are scoped to whoever can exec into or inspect a *live* container. Secrets baked into image layers/config persist for the lifetime of every image ever built and pushed — including old images retained in registry history after a secret has been rotated — and are readable by anyone with mere *pull* access to the registry, with no need to compromise the running application or gain shell access at all.

**Preconditions / reachability**: exploitation requires access to the Railway project's image storage or build logs, or to the CI/CD credential that can trigger/pull a build (none of which the current codebase's application-layer controls protect against — this is an infrastructure/pipeline boundary). It is not directly internet-reachable by an anonymous attacker, which is why this is rated High rather than Critical.

**Existing mitigations and why they're insufficient**: `.dockerignore` correctly excludes `.env`/`.env.*` from the build context, which prevents the separate (and more obviously risky) mistake of copying a local dotenv file into the image — but this protection is orthogonal to the `ARG`/`ENV` mechanism above, which sources values from Railway's build-arg forwarding, not from a copied file.

**Attack scenario**

1. Attacker prerequisite: any credential or access path that can pull the `outpay-web` (or worker) image from Railway's build/registry storage, or read CI build logs/history for the project — e.g., a compromised deploy token, an over-scoped CI integration, or insider/registry-provider access.
2. Attacker pulls or inspects the image: `docker inspect <image>` or `docker history --no-trunc <image>`.
3. Every `ENV` value baked at build time — including `DATABASE_URL` (full Postgres credentials), `BETTER_AUTH_SECRET` (session/token signing key), `ALCHEMY_WEBHOOK_SIGNING_KEY` (lets the attacker forge trusted "payment confirmed" webhooks), `MERCHANT_WEBHOOK_SECRET_ENCRYPTION_KEY` (decrypts every merchant's stored webhook signing secret, enabling forged outbound-webhook-equivalent trust), and `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` (object storage) — is recovered in plaintext.
4. Resulting impact: direct database access (read/write to all merchant, checkout, payment, and user data), forged Alchemy webhooks that could be used to attempt to trigger false "paid" states (subject to the payment worker's independent on-chain re-verification — see Positive Controls, which meaningfully limits but does not eliminate this branch of impact), decrypted merchant webhook secrets, and object-storage tampering.
5. Chaining: combined with `BETTER_AUTH_SECRET` exposure, an attacker could forge valid Better Auth session tokens, potentially enabling authentication bypass into the dashboard and admin console (pending confirmation of Better Auth's exact token-signing mechanism — flagged in Open Questions).

**Impact**: Confidentiality — Critical (every production credential). Integrity — High (DB write access, decrypted webhook secrets). Availability — High (DB/infra credential holder can disrupt service). Financial impact — indirect but severe: this is the master-key set for the entire platform's data plane.

**Remediation**

*Immediate containment*: treat every secret currently declared as a Dockerfile `ARG` as potentially exposed if any image has ever been built with real values populated (which is the documented, intended deployment path per `DEPLOYMENT.md`). Rotate `BETTER_AUTH_SECRET`, `ALCHEMY_WEBHOOK_SIGNING_KEY`, `MERCHANT_WEBHOOK_SECRET_ENCRYPTION_KEY` (requires a re-encryption migration for existing stored webhook secrets — see Migration Considerations), database password, and AWS/Tigris keys. Audit Railway's image/build retention and purge old image history if the platform supports it.

*Permanent fix*: remove secret values from the build stage entirely. Options, in order of preference:
1. **Move any build-time need for these values out of the build.** If `bun run build` only needs them because a server module (e.g. `src/lib/auth/server.ts`, which opens a `Pool` at import time and throws if `BETTER_AUTH_SECRET` is absent) is evaluated during Next.js's build-time static analysis/prerendering, restructure that module so secret-dependent initialization is lazy (executed at request time / first use inside a route handler), not at module load time. This is very likely the actual reason all of these were added as `ARG`/`ENV` — confirm by testing whether `bun run build` succeeds with only non-secret build args set once initialization is made lazy.
2. **Use Docker BuildKit secret mounts** (`RUN --mount=type=secret,id=database_url ...`) for anything that genuinely must be available at build time, which are never written into the final image layer or `ENV`.
3. **Switch to a multi-stage build** with a `builder` stage (which may need build-time secrets, mounted per #2, not via `ARG`→`ENV`) and a slim final `runner` stage that copies only the built `.next` output / `node_modules` and receives all secrets exclusively via Railway's runtime environment injection — never via `ARG`.
4. Remove every `ARG`/`ENV` pair for secret-shaped variables from the `Dockerfile`; rely entirely on Railway's runtime variable injection (which the application already correctly reads via `process.env` everywhere sampled in this audit).

Example secure pattern (multi-stage, runtime-only secrets):

```dockerfile
# --- builder ---
FROM oven/bun:1.3.14 AS builder
WORKDIR /app
COPY package.json bun.lock ./
RUN bun install --frozen-lockfile --ignore-scripts
COPY . .
# Only non-secret build-time config here; make any secret-dependent
# module initialization lazy so the build does not need real secrets.
RUN bun run build

# --- runner ---
FROM oven/bun:1.3.14 AS runner
WORKDIR /app
ENV NODE_ENV=production
COPY --from=builder /app/.next ./.next
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/package.json ./package.json
# No ARG/ENV for secrets here — Railway injects them into the
# container's runtime environment at deploy time.
CMD ["bun", "run", "start"]
```

*Verification*: after remediation, run `docker build` locally with dummy build args and confirm `docker history --no-trunc` and `docker inspect --format='{{.Config.Env}}'` show no secret-shaped values; confirm the app still starts and passes `/api/health` when secrets are supplied only via `docker run -e`.

*Regression test*: add a CI step (or a documented manual pre-release check) that runs `docker history --no-trunc <built image>` and greps for known secret-variable names, failing the build if any are found with non-empty values.

*Migration considerations*: rotating `MERCHANT_WEBHOOK_SECRET_ENCRYPTION_KEY` requires decrypting all existing `webhook_endpoints` rows with the old key and re-encrypting with the new one in the same maintenance window (a versioned re-encryption migration, not a config-only change, since `src/lib/webhooks/secrets.ts` has no key-rotation/versioning support beyond the fixed `ENCRYPTION_VERSION = "v1"` format tag).

---

## Medium-Severity Findings

### SEC-002 — Missing clickjacking protection on the customer-facing payment page

- **Severity**: Medium (CVSS 3.1 estimate: 4.3 — `AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N`)
- **CWE**: CWE-1021 (Improper Restriction of Rendered UI Layers or Frames)
- **OWASP**: A05:2021 – Security Misconfiguration
- **Confidence**: Confirmed
- **Affected components**: All pages (no global header policy); most relevant to `src/app/checkout/[id]/page.tsx` → `src/views/CustomerCheckout.tsx`
- **Discovery method**: Manual review (grep for `X-Frame-Options`/`frame-ancestors`/CSP across `src/`, cross-referenced against `next.config.ts` and `src/proxy.ts`)

**Root cause**

A repository-wide search found exactly one place that sets any frame-restriction or CSP header — `src/app/api/store-logo/[assetId]/route.ts:55-56`, which is scoped only to the logo-image asset response. `next.config.ts` contains no `headers()` configuration, and `src/proxy.ts` only performs a cookie-presence redirect check; it does not attach any security headers. This means every page in the application, including the public payment page, is frameable by any third-party origin by default.

`src/views/CustomerCheckout.tsx` renders the exact expected amount, the merchant's payout wallet address, a "copy address" control, and an "Open wallet" payment-initiation control (`onClick={openWallet}` at line ~300) that constructs a payment request targeting that address. This is precisely the class of page clickjacking protections exist to defend, per OWASP's Clickjacking Defense Cheat Sheet guidance for any page containing a state-changing or payment-initiating action.

**Attack scenario**

1. Attacker hosts a page that embeds `https://outpay.tech/checkout/{victim-relevant-checkout-id}` (or a checkout ID the attacker created/controls the amount for) in a transparent or disguised `<iframe>`.
2. Attacker overlays deceptive UI elements aligned with the "copy address" or "Open wallet" controls.
3. Victim, believing they are interacting with the attacker's page, clicks through to the framed Outpay control — e.g., is induced to copy a wallet address they believe is something else, or to trigger the wallet-open deep link in a context designed to reduce their scrutiny of the destination/amount before confirming in their external wallet app.
4. Because final transaction approval happens inside the customer's own external wallet application (outside the iframe), this does not directly enable silent fund theft by itself — the practical impact is UI-redress / social-engineering amplification (tricking a user about what they are approving or which address they are sending to), which is why this is rated Medium rather than High.
5. Chaining: combined with any future feature that performs an in-page wallet-signing action (e.g., an injected `window.ethereum` connect-and-sign flow), this would escalate materially, since clickjacking could then trick a user into approving an actual on-page transaction without leaving the framed context.

**Impact**: Integrity — Low/Medium (UI-redress against a payment-relevant page). Confidentiality — None directly. Reputational — Medium for a payment product.

**Remediation**

Add global frame and content-security headers via `next.config.ts`'s `headers()` API (or an equivalent applied in `src/proxy.ts`), defaulting to deny framing, with a documented, narrow allow-list only if/when a legitimate embeddable-checkout product requirement exists:

```ts
// next.config.ts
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
```

If an embeddable checkout widget is a deliberate future product feature, scope `frame-ancestors` to an explicit, merchant-verified allow-list rather than leaving it unset.

*Verification*: after deployment, confirm `curl -I https://<host>/checkout/<id>` returns `X-Frame-Options: DENY` and the CSP header; confirm the page fails to render inside a manually constructed test `<iframe>` in a browser.

*Regression test*: add a Playwright test (the repo already has `@playwright/test` configured) asserting the presence of these headers on at least the checkout and dashboard routes.

---

## Low-Severity Findings

### SEC-003 — Inconsistent client-IP trust order for rate-limit scoping

- **Severity**: Low (CVSS 3.1 estimate: 3.1 — `AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L`, and only when the deployment topology assumption is violated)
- **CWE**: CWE-348 (Use of Less Trusted Source)
- **Confidence**: Confirmed (code-level); **exploitability is environment-dependent**
- **Affected component**: `src/lib/security/rate-limit.ts:407-417` (`getClientIp`)

**Detail**

`getClientIp` resolves the caller's IP for per-IP rate-limit bucketing by checking headers in this order: `x-forwarded-for` → `cf-connecting-ip` → `x-real-ip`. This is inconsistent with the trust order intentionally chosen for Better Auth's own per-client rate limiting in `src/lib/auth/server.ts:37`, which explicitly prioritizes `x-real-ip` first specifically because Railway's edge is documented (`DEPLOYMENT.md`) to forward the trusted client address via `X-Real-IP`, while `X-Forwarded-For` is explicitly called out there as attacker-influenceable if a broad trusted-proxy range were configured. `rate-limit.ts` does not follow that same documented reasoning.

Because the application's own deployment documentation states the web process must never be exposed directly (only reachable behind Railway's edge), this is not exploitable under the intended, documented production topology — but it is a latent risk if that assumption is ever violated (e.g., a direct public port, a misconfigured reverse proxy, or a future non-Railway deployment target), and it is an internal inconsistency between two rate-limiting implementations in the same codebase that should share one hardened IP-resolution helper.

**Impact**: bounded to per-IP rate-limit bucket manipulation (an attacker could set an arbitrary `X-Forwarded-For` value to reset their own rate-limit bucket if directly reachable). No authentication or authorization impact.

**Remediation**: extract one shared, hardened `getClientIp` helper used by both `rate-limit.ts` and `auth/server.ts`, prioritizing `x-real-ip` first per the already-documented trust model, and use it consistently (including in `src/app/api/internal/provider-webhooks/alchemy/route.ts`'s separate `readSourceIp`, which has a third, again-inconsistent header order).

**Verification**: unit test asserting the shared helper ignores `X-Forwarded-For` when `X-Real-IP` is present.

---

## Informational Findings

### SEC-004 — Logo upload trusts client-declared Content-Type only

`src/lib/dashboard/server.ts:3988` (`uploadStoreLogo`) and `src/lib/storage/logo-policy.ts` validate the browser-supplied `File.type` against an allow-list (`image/png`, `image/jpeg`, `image/webp`; SVG explicitly rejected) but do not verify the actual file signature/magic bytes. A client could send a spoofed `Content-Type` header with non-image bytes. **This is not currently exploitable for XSS or code execution**: the serving route (`src/app/api/store-logo/[assetId]/route.ts:51-59`) already applies `Content-Security-Policy: default-src 'none'; script-src 'none'; object-src 'none'` and `X-Content-Type-Options: nosniff`, which is the correct, effective mitigation regardless of the uploaded content. Recommended as defense-in-depth: validate the first bytes of the buffer against known PNG/JPEG/WebP magic numbers server-side before upload, independent of the declared `Content-Type`.

### SEC-005 — Legacy API key format still accepted

`src/lib/auth/api-key.ts:80-92` (`parseApiKeyToken`) continues to accept the legacy `outpay_<env>_<hex>` key format alongside the current `ck_<env>_<prefix>_<secret>` format, for backward compatibility with keys issued before the current format shipped. For legacy keys, the DB lookup "prefix" is derived as `trimmedToken.slice(0, 14)` — i.e., the first two characters *beyond* the fixed literal prefix (`outpay_test_`/`outpay_live_`, 12 chars) are treated as public/indexed lookup material rather than secret material, marginally reducing the effective secret entropy used for the indexed-lookup portion of legacy keys only (the full-token comparison remains timing-safe and the reduction is on the order of 8 bits, not practically brute-forceable). Recommend an explicit sunset plan: identify any remaining legacy-format keys in production, prompt affected merchants to rotate to the current format, and remove legacy-format support on a fixed timeline.

### SEC-006 — Single-stage Docker image ships full source and devDependencies to production

The `Dockerfile` uses one stage for both build and runtime (`COPY . .` followed by `bun run build` in the same image that ships), so the production container includes the full source tree, test files, and (unless `bun install --frozen-lockfile --ignore-scripts` is later followed by a prune step, which it is not) devDependencies. This increases image size and the in-container attack surface if the container is ever compromised (more tooling/code available to an attacker who gains a shell), and directly compounds SEC-001 by keeping build-time secret-bearing layers in the same image that runs in production. Recommend adopting the multi-stage pattern described in SEC-001's remediation, which resolves both issues together.

---

## Attack Chains and Compound Risks

**Chain 1: Build-artifact compromise → full platform compromise**
- **Contributing findings**: SEC-001 (secrets in image) + SEC-006 (full source/tooling in the same image).
- **Required conditions**: attacker gains pull/inspect access to a built image or CI build history.
- **Combined impact**: SEC-001 alone yields every infrastructure credential; SEC-006 means the same compromised image also hands the attacker the complete application source (useful for finding any not-yet-discovered logic flaws) and a ready-made execution environment (Bun runtime + full `node_modules`) to act on those credentials from. Together these turn a registry/CI-level access event into a near-complete platform compromise rather than "just" a credential leak.
- **Likelihood**: Low-to-Medium (requires a specific, non-internet-facing access path), but the impact ceiling is severe for a payments platform.
- **Recommended remediation order**: fix SEC-001 and SEC-006 together via the multi-stage Docker rebuild — they share one fix.

**Chain 2: Clickjacking → social-engineered payment-detail confusion**
- **Contributing findings**: SEC-002 alone (no second finding chains into it, since final signing happens outside the iframe in the customer's wallet app — this materially limits escalation today).
- **Required conditions**: victim visits an attacker-controlled framing page while a valid checkout is open.
- **Combined impact**: currently bounded to UI-redress/confusion, not direct fund theft, because there is no in-page wallet-signing surface found in this codebase to chain into (confirmed by grep — no `window.ethereum`/injected-wallet-connect code was found on the checkout page). Flagged as a chain to monitor: if an in-page wallet-connect/sign flow is added in the future, SEC-002 must be fixed first, or the new feature will convert this from Medium to High/Critical.
- **Likelihood**: Low today; **would become High priority prior to shipping any in-page wallet-signing feature.**

No other cross-finding chains were identified; the remaining Low/Informational items are independent and narrowly scoped.

---

## Authentication Review

Better Auth (`src/lib/auth/index.ts`) is configured with: email/password (min length 8, 1-hour password-reset token expiry, generic response on both known/unknown email per Better Auth's built-in anti-enumeration contract, explicitly preserved in `sendResetPassword`'s error handling), Google OAuth (conditionally enabled only when both `GOOGLE_CLIENT_ID`/`GOOGLE_CLIENT_SECRET` are configured), a single explicit `trustedOrigins: [AUTH_ORIGIN]` (derived from `BETTER_AUTH_URL`/`APP_BASE_URL`, not attacker-influenceable), and the `nextCookies()` plugin for correct cookie handling in Next.js Server Actions/Route Handlers. `BETTER_AUTH_SECRET` is required at startup (`if (!AUTH_SECRET) throw ...`), satisfying fail-fast configuration validation.

Targeted advisory research (see Appendix B) found a cluster of real 2026 Better Auth CVEs (account takeover via unverified OAuth email auto-link, SSO-plugin SSRF, device-authorization and OAuth-token-family race conditions), all fixed in `better-auth@1.6.11`. The locked version in `bun.lock` is `better-auth@1.6.23` — already above the fixed threshold — and none of the vulnerable plugins (`sso`, `deviceAuthorization`, `organization`, `oidc-provider`, `mcp`) are enabled in this codebase's `betterAuth({...})` configuration (only `nextCookies()` and `socialProviders.google` are configured). **Not exploitable here**, on both patch-level and reachability grounds.

`src/proxy.ts` performs only an "optimistic" cookie-presence check before rendering protected page routes (`/admin`, `/dashboard`, `/checkouts`, `/payments`, `/settings`, `/onboarding`, `/developers`) and explicitly documents that the authoritative check happens server-side. This was verified: every sampled server function that returns merchant or admin data (`getMerchantContext()`, `requireAdmin()`) independently re-validates the session via `getServerSession()` and throws if absent — meaning even a hypothetical framework-level bypass of the `proxy.ts` layer (the general class of issue behind the real-world `CVE-2025-29927` Next.js middleware bypass) would only skip a login-redirect UX nicety, not an actual authorization control. This is a deliberate and effective defense-in-depth architecture and is credited under Positive Security Controls.

API-key authentication (`src/lib/auth/api-key.ts`) hashes the secret with SHA-256, compares with `timingSafeEqual` after equalizing buffer length (avoiding both a timing side-channel and a `timingSafeEqual` length-mismatch exception), and derives `merchant_id`/scopes exclusively from the matched database record — never from client-supplied input.

No authentication bypass, session-fixation, or credential-handling defect was found.

---

## Authorization and Tenant-Isolation Review

`getMerchantContext()` (`src/lib/dashboard/server.ts:489-639`) is the single resolver used across the dashboard/API surface: it maps the authenticated session's email to a `merchant_members`/`user_profiles` join (falling back to `merchants.created_by_user_id` for the merchant-creator edge case) and returns a `merchant_id` and `role`. Every mutation function sampled (`deactivateCheckout`, `replacePrimaryWallet`, `revokeApiKey`, `uploadStoreLogo`, and others) either calls `getMerchantContext()` directly or receives a merchant-scoped filter derived from it, and every corresponding SQL statement includes `where merchant_id = ${context.merchant.merchantId}` (or an equivalent join constraint) — confirmed by direct reading of `deactivateCheckout` (checkout IDOR-safe, `for update` row lock, transactional), `replacePrimaryWallet` (role-gated to `owner`/`admin`, plus a cryptographic wallet-ownership signature proof — see Session and Token Security Review), and `revokeApiKey` (`where id = ${apiKeyId} and merchant_id = ${merchantId}`).

Admin authorization (`requireAdmin()`, `src/lib/admin/server.ts:155-229`) is independently and consistently DB-backed: it re-resolves the session on every call, checks `admin_users.is_active = true` joined through `user_profiles`, logs denials, and is invoked at the top of every sampled admin server function (merchant disable, checkout/payment listing, provider-health, reconciliation, risk, webhook-failure retry). No admin route was found that trusted a client-supplied role/flag.

Public v1 API scope enforcement was verified on both checkout-create (`checkouts:create` required) and checkout-read (`checkouts:read` or `payments:read` required) routes; the merchant ID used for every downstream query is the one attached to the authenticated API-key record, never a client-supplied value.

No IDOR, mass-assignment, or cross-tenant access path was found in the routes and library functions sampled. This does not constitute a proof of absence across all ~30 route handlers not individually cited above — see Limitations.

---

## Session and Token Security Review

Session cookies follow Better Auth's standard naming (`better-auth.session_token`, with `__Secure-` prefix support recognized in `src/lib/auth/cookies.ts`). The wallet-ownership proof flow (`src/lib/wallet/verify-signature.ts`) is a notable, well-built control: a merchant proves control of a new payout wallet by signing a challenge message embedding the address and a timestamp; the server independently reconstructs the challenge, recovers the signer via `viem`'s `recoverMessageAddress`, and rejects signatures older than `WALLET_CHALLENGE_MAX_AGE_MS` (5 minutes) — a correct, explicit replay-window control, combined with EIP-55 checksum validation and role-gating (`owner`/`admin` only) at the call site.

Outbound merchant-webhook HMAC signing (`src/lib/webhooks/sign.ts`) signs `${timestamp}.${body}` with HMAC-SHA256, and documents that merchants are expected to reject stale timestamps on their end — standard, correct webhook-signing design (matching the pattern used by Stripe and similar providers).

---

## API Security Review

REST-only (no GraphQL). All sampled mutation routes apply Zod schema validation before touching the database, and rate-limit checks precede expensive work. Pagination/list-endpoint bounding was not exhaustively verified across every list route (see Limitations) but the sampled `getCheckoutListPageData`/`listMerchantPayments` functions accept explicit filter/date-range parameters rather than returning unbounded result sets. Idempotency-Key handling for `POST /api/v1/checkouts` is implemented via a dedicated `api_idempotency_keys` table scoped by `(merchant_id, request_method, request_path, idempotency_key)`, with request-hash comparison to detect and reject a reused key sent with a different body (`IDEMPOTENCY_KEY_REUSED`, 409) — correct, standards-aligned idempotency semantics.

---

## Frontend and Browser Security Review

Exactly one use of `dangerouslySetInnerHTML` exists in the codebase (`src/components/seo/JsonLd.tsx`), and it correctly escapes `<` before embedding JSON-LD, preventing `</script>`-based breakout — confirmed by direct reading, with an inline comment and a `biome-ignore` justification documenting the sanitization. No other raw-HTML rendering, `innerHTML`, or `document.write` usage was found. React's default JSX escaping is relied on elsewhere, which is appropriate per this audit's scope (React/JSX text interpolation is not treated as an XSS vector). The legal-document Markdown renderer (`src/lib/legal/markdown.ts`) parses static, hardcoded document source into a typed block structure rendered through normal JSX (not raw HTML), so it carries no XSS risk regardless of the (currently static, non-user-controlled) source content. See SEC-002 for the one confirmed frontend-adjacent gap (missing frame/CSP headers).

---

## Input Validation and Injection Review

No SQL injection was found. The application uses two Postgres client libraries (`postgres` and `pg`, both present in `package.json`) via tagged-template query builders (`sql\`...${value}...\``), which parameterize interpolated values by construction; every query sampled across `src/lib/dashboard/server.ts`, `src/lib/payments/match-payment.ts`, `src/lib/auth/api-key.ts`, `src/lib/auth/server.ts`, and `scripts/db/clear.ts` uses this pattern correctly. The one place raw/unsafe SQL composition appears — `scripts/db/clear.ts`'s use of `sql.unsafe()` to build a dynamic `TRUNCATE` statement — validates every schema/table identifier against a strict allow-list regex (`IDENTIFIER_PATTERN = /^[A-Za-z_][A-Za-z0-9_]*$/`) before interpolation, and the identifiers themselves are sourced from `information_schema.tables` (catalog metadata), not user input; this is a safe, well-guarded pattern (see Positive Security Controls). No command injection, template injection, unsafe deserialization, or `eval`/`Function`/dynamic-`require` usage was found in application code.

Checkout amount validation (`src/lib/validation/routes.ts:219-238`) requires a positive decimal string with at most two decimal places via regex plus an explicit positivity `refine()`, and downstream parsing (`src/lib/payments/usdc.ts`) converts to integer base units — no floating-point money arithmetic was found anywhere in the payment-matching path.

---

## Database Security Review

34 migrations were reviewed at a structural level. Money columns use `BIGINT`/integer base units (confirmed in `ARCHITECTURE.md`'s schema outline and corroborated by application-level `BigInt` usage throughout `match-payment.ts`). Idempotency-critical unique constraints are present at the database layer (not just application logic): `UNIQUE(chain, tx_hash, log_index)` on chain events/transactions, `UNIQUE(provider, provider_event_id)` on raw provider events, and `UNIQUE(checkout_session_id)` on payments — meaning even a duplicate-processing bug in application code would be caught by a constraint violation rather than silently corrupting state. `scripts/db/clear.ts`, the one destructive operational script in the repository, implements the full Destructive Operation Protocol expected for financial systems: dry-run by default, a production-host-pattern guard requiring an explicit `--i-understand-this-is-production` flag, and an interactive exact-database-name confirmation prompt before any `TRUNCATE` executes — a strong positive control, credited below.

Live database network exposure (public vs. private-only Postgres endpoint) is a Railway dashboard setting and could not be independently verified from the repository; `DEPLOYMENT.md` documents the intended private-only configuration and explicitly warns against using `DATABASE_PUBLIC_URL` for application traffic, which the code (`src/lib/database/config.ts`, referenced by `getPrimaryDatabaseConnectionCandidate`) is designed to avoid by preferring `DATABASE_URL`.

---

## File-Handling Review

See SEC-004. Storage keys are generated from a fresh server-side `randomUUID()` (`src/lib/storage/tigris.ts` / `uploadStoreLogo`), not from user-supplied filenames or paths, eliminating path-traversal risk on the object-storage key. Upload size is bounded (`LOGO_MAX_BYTES = 5 * 1024 * 1024`). The asset-serving route applies a hardened, effective CSP specifically because SVG (the classic image-upload XSS vector) is excluded from the content-type allow-list and, even if a spoofed non-image file were stored, `script-src 'none'` plus `X-Content-Type-Options: nosniff` prevents script execution when the object is later served.

---

## Cryptography and Secret-Management Review

AES-256-GCM is used correctly for merchant webhook-secret encryption at rest (`src/lib/webhooks/secrets.ts`): a fresh random 12-byte IV is generated per encryption via `randomBytes`, the 16-byte GCM authentication tag is validated on decrypt (`decipher.setAuthTag`), and the encryption key is validated to be exactly 32 bytes (accepting base64/base64url/hex/raw encodings) with a fail-fast error if misconfigured or short. HMAC-SHA256 is used correctly for both inbound Alchemy webhook verification and outbound merchant webhook signing, in both cases with `timingSafeEqual` (length-checked first to avoid an exception on mismatched lengths) rather than `===`/`Buffer.equals`. No home-grown cryptography, no hardcoded keys, and no use of `Math.random()` for anything security-sensitive were found (`randomBytes`/`randomUUID` are used consistently for tokens, storage keys, and slug-uniqueness suffixes). See SEC-001 for the one significant secret-*handling* (as opposed to secret-*algorithm*) gap found.

---

## Data-Protection and Privacy Review

Customer PII collected at checkout (email, metadata) is validated via Zod (`.email()`) before storage and was not found rendered as raw HTML anywhere. No evidence of PII or secret values being written to structured logs was found in the sampled logging call sites (`src/lib/logging/logger.ts` usage throughout consistently logs IDs — `merchant_id`, `checkout_ref`, `request_id` — rather than raw payloads or credentials); the Alchemy webhook intake path explicitly hashes the raw body for logging on invalid-signature events rather than logging the payload itself (`hashRawBody`).

---

## Payment and Financial-Flow Review

Covered in depth above (Payment and Webhook and Business-Logic sections). Summary: `evaluatePaymentMatch` (`src/lib/payments/match-payment.ts:152-233`) implements every check specified in `ARCHITECTURE.md`'s payment-matching rules table — checkout-status eligibility, duplicate-transaction rejection, exact chain match, exact token-contract match, exact recipient match, expiry-plus-grace-window handling, and a three-way amount policy (`underpaid`/`exact-or-slight-overpay`/`large_overpay`) prior to a confirmation-threshold gate — as a pure, independently testable function, with all persistence side effects handled transactionally afterward (`persistEvaluation`, wrapped in `sql.begin(...)`). A payment is never marked `paid` from client- or webhook-supplied status alone; the payment worker and reconciler both independently re-derive the outcome from on-chain data via the provider router.

---

## Blockchain and Web3 Review

No smart contracts exist in this repository (confirmed against `ARCHITECTURE.md`'s explicit "Build Later" / non-custodial MVP framing — no `PaymentRouter` contract is present). Wallet-address handling uses `viem`'s `isAddress`/`recoverMessageAddress`, not a custom implementation. The RPC provider router (`src/lib/providers/provider-router.ts`) reads from fixed, environment-configured endpoints only (`ALCHEMY_BASE_RPC_URL`, `CHAINSTACK_BASE_RPC_URL`), validated as absolute URLs at module load (`URL.canParse`), with no user-influenced host/path construction — no SSRF surface was found in the provider-routing layer. Chain reorg handling and confirmation-threshold logic (`computeConfirmations`) were reviewed and found consistent with the documented design; a `failed_reorg` transition path exists in the schema per `ARCHITECTURE.md`, though full reorg-handling code paths were not exhaustively traced end-to-end in this pass (see Limitations).

---

## Webhook and Event-Processing Review

Inbound (Alchemy → platform): signature verified via HMAC-SHA256 with `timingSafeEqual` before any downstream processing occurs; raw events are persisted idempotently (`UNIQUE(provider, provider_event_id)` with `ON CONFLICT DO NOTHING`) regardless of signature validity (for audit-trail purposes), but normalization/enqueueing into the processing pipeline is gated strictly behind a valid signature — an invalid signature returns `401` and nothing further is processed. A lightweight in-process rate limiter is applied to this endpoint independent of the general API rate limiter.

Outbound (platform → merchant): HMAC-signed with a timestamp header, delivered by a dedicated worker with retry/backoff (per `ARCHITECTURE.md`'s documented 7-attempt schedule), decrypting the merchant's stored secret just-in-time for signing via `decryptWebhookSigningSecret`.

---

## Background Worker and Queue Review

BullMQ job IDs use `|` as a field separator (not `:`), consistent with the documented rationale in `ARCHITECTURE.md` (BullMQ's special handling of colon-delimited custom job IDs). Per `DEPLOYMENT.md`, workers handle `SIGTERM` via `Worker.close()` (drain in-flight jobs, stop accepting new ones) within a 30-second Railway draining window, and the reconciler/health-check schedulers await their current cycle before exiting — reducing the risk of a deploy silently abandoning an in-flight job mid-write. Idempotent job design is reinforced at the database layer (unique constraints), providing a backstop against duplicate-processing bugs independent of queue-level guarantees.

---

## Business-Logic Security Review

The underpaid/overpaid/late-payment/wrong-token/wrong-chain/recipient-mismatch business rules are implemented as an explicit, exhaustively-cased state machine (`PaymentMatchEvaluationResult["outcome"]`) rather than ad hoc conditionals, with every branch persisting a `payment_match_failures` audit row and a merchant-visible notification. `selectBestIntentCandidate` correctly refuses to guess when multiple pending checkouts share the same recipient/chain/token/amount (returns `null` rather than an ambiguous match) unless exactly one candidate uniquely matches — a sound anti-ambiguity design choice directly addressing the "two pending invoices with the same amount" risk that `ARCHITECTURE.md` itself calls out as a known limitation of direct-wallet settlement.

---

## Dependency and Supply-Chain Review

See Appendix B for the researched advisory matrix. `overrides: { "postcss": "8.5.16" }` in `package.json` indicates the team is already actively pinning a transitive dependency, a positive supply-chain hygiene signal. `bun install --frozen-lockfile` is used in both CI and the Dockerfile, preventing unpinned/drifted installs. `bun install --frozen-lockfile --ignore-scripts` is used in the Dockerfile specifically (install-script suppression — a good supply-chain-hardening default that reduces the blast radius of a compromised transitive dependency's postinstall script), though notably CI's `bun install --frozen-lockfile` (`.github/workflows/ci.yml`) does **not** pass `--ignore-scripts`, an inconsistency worth closing (Hardening Backlog).

---

## Infrastructure and Cloud Configuration Review

Covered under SEC-001/SEC-006 for the Dockerfile. `railway.json`/`railway.*.json` correctly configure `healthcheckPath: /api/health` and `drainingSeconds: 30` per service, matching `DEPLOYMENT.md`. `GET /api/health` is intentionally unauthenticated (required for Railway's health probe) and was confirmed to return `503` when Postgres is unreachable rather than a false-positive `200` — correct fail-closed health-check design. Live network topology (private-only Postgres/Redis, no public worker domains, IAM scope on the AWS/Tigris credentials) is a Railway-dashboard-level configuration that cannot be verified from the repository alone; `DEPLOYMENT.md` documents the intended configuration in detail, including an explicit, still-open backup/restore verification checklist (`DEPLOYMENT.md`'s "Verification record" table is templated but not yet filled in) which the operator should complete before relying on this report as evidence of production readiness.

---

## Container and Runtime Security Review

The `Dockerfile` does not set a `USER` instruction, so the container runs as root by default (the `oven/bun` base image's default user). Combined with SEC-001/SEC-006, this is a compounding hardening gap: prefer running as a non-root user in the final image. No `EXPOSE` is declared (Railway does not require it, but its absence is not itself a vulnerability). No privileged-mode or host-mount configuration was found (Railway does not expose these controls to application code in this deployment model).

---

## CI/CD and Repository Security Review

`.github/workflows/ci.yml` was reviewed and found well-constructed: `permissions: contents: read` (least-privilege default), only disposable, hardcoded-as-intentional local Postgres test credentials are used (explicitly commented as such, and matching `docker-compose.test.yml`'s local-only fixture credentials), `concurrency` cancellation is configured, the Bun version is pinned (`bun-version: 1.3.14`, matching the `Dockerfile`'s base image tag), and third-party actions are pinned by major version tag (`actions/checkout@v4`, `oven-sh/setup-bun@v2` — not pinned to an immutable SHA, a common and generally lower-severity practice; noted in the Hardening Backlog rather than as a primary finding, consistent with this audit's guidance that most GitHub Actions findings require a concrete, specific attack path to warrant reporting, and none was found here since the workflow only runs on `pull_request`/`push` with no production secrets in scope and no `pull_request_target` usage). No secrets are exposed to CI beyond the disposable test database credentials.

---

## Logging, Monitoring, and Incident-Response Review

Structured JSON logging (`pino`) is used consistently; log levels are used appropriately in the samples reviewed (`warn` for rejected webhooks/admin-access denials, `error` for intake/processing failures with the original error attached). Correlation is supported via `request_id`/`merchant_id` fields set through `setRequestMerchantId`/`withRequestLogging`. `emitMetric`/`METRIC_NAMES` provides the operational counters documented in `ARCHITECTURE.md` (webhook latency, provider failover count, etc.). Formal incident-response runbook coverage exists in `DEPLOYMENT.md` for database recovery specifically, but broader security-incident response (e.g., secret-rotation runbook, which SEC-001's remediation will require) is not yet documented — see Hardening Backlog.

---

## Denial-of-Service and Resource-Exhaustion Review

Out of primary scope per this audit's severity framing (DoS findings are typically lower-priority for a report of this kind and were not exhaustively pursued), but noted qualitatively: rate limiting is implemented and applied broadly across sampled routes (`consumeRateLimit`/`RATE_LIMIT_POLICIES`), including a dedicated, separate limiter on the Alchemy webhook intake path. The block-timestamp cache in `match-payment.ts` is explicitly bounded (`BLOCK_TIMESTAMP_CACHE_MAX_SIZE = 5000`, with oldest-entry eviction) — a specific, deliberate unbounded-memory-growth mitigation worth crediting.

---

## Error-Handling and Information-Disclosure Review

Error responses sampled across API routes (`jsonError`/`publicApiError` helpers) return structured `{code, message}` bodies without stack traces or internal path/config disclosure. `/api/health`'s `503` response was confirmed not to leak connection-string or credential detail. No evidence of verbose framework error pages or debug-mode leakage was found in the reviewed route handlers.

---

## Concurrency and State-Integrity Review

`deactivateCheckout` uses `SELECT ... FOR UPDATE` inside a transaction to prevent a race between two concurrent deactivation attempts. Payment-intent/checkout status transitions in `persistEvaluation` are wrapped in `sql.begin(...)` and rely on database unique constraints (not just application-level checks) as the ultimate idempotency backstop for concurrent/duplicate chain-event processing — a sound design for a system that must tolerate at-least-once delivery from both the webhook path and the reconciler path converging on the same checkout.

---

## Code-Quality Risks With Security Impact

The inconsistent `getClientIp`/`readSourceIp` implementations (three slightly different header-priority orders across `rate-limit.ts`, `auth/server.ts`, and the Alchemy webhook route) are the main code-quality-with-security-impact item found (SEC-003); consolidating into one shared, well-tested helper would remove the inconsistency and make the intended trust model auditable in one place.

---

## Positive Security Controls

The following controls were verified by direct code inspection and are called out because they represent genuinely correct, non-trivial security engineering:

- **Central, consistently-applied merchant-authorization resolver** (`getMerchantContext()`) used across every sampled dashboard/API mutation, eliminating an entire class of IDOR bugs by construction.
- **DB-backed admin allow-list, re-checked on every request** (`requireAdmin()`), with audit logging of denials.
- **API-key authentication**: SHA-256 hashed storage, `timingSafeEqual` comparison with length-equalization, scope enforcement, merchant ID sourced only from the matched record.
- **Wallet-ownership cryptographic proof** for payout-wallet changes: signature recovery via `viem`, a 5-minute replay window, EIP-55 checksum validation, and role gating — a materially above-average control for this feature.
- **AES-256-GCM webhook-secret encryption at rest** with random per-encryption IVs and authenticated-tag verification.
- **HMAC-SHA256 verification (inbound) and signing (outbound) for all webhook traffic**, timing-safe compared in both directions.
- **Payment state is never trusted from the client or from a single unverified webhook** — the matching engine independently re-derives outcomes from on-chain data, with a three-layer detection design (webhook, recent-block reconciliation, deep reconciliation) matching the documented architecture.
- **Database-level idempotency constraints** backstopping application-level idempotency logic across chain events, provider events, and payments.
- **Destructive operations protocol correctly implemented** in `scripts/db/clear.ts`: dry-run default, production-host detection, explicit override flag, interactive exact-name confirmation, and SQL-identifier allow-listing before any dynamic SQL construction.
- **JSON-LD injection defense**: the one `dangerouslySetInnerHTML` use case in the codebase correctly escapes `<` to prevent script-tag breakout.
- **File-upload defense-in-depth**: SVG explicitly excluded from the upload allow-list, and the serving route independently applies a hardened CSP that would neutralize script execution even if the content-type check were bypassed.
- **RPC error-message sanitization**: provider-router logging redacts URLs from error messages before logging, preventing embedded RPC API keys from leaking into logs.
- **Fail-fast configuration validation**: `BETTER_AUTH_SECRET`, RPC URLs, and the webhook-encryption key are all validated (presence, format, byte-length) at module load rather than lazily at first use, surfacing misconfiguration immediately rather than at an unpredictable runtime moment.
- **CI hygiene**: least-privilege `permissions: contents: read`, disposable-only test credentials, frozen lockfile installs, pinned tool versions.

---

## Prioritized Remediation Roadmap

### Immediate
- **SEC-001**: Begin secret rotation planning for every credential that has ever been baked into a built image under the current `Dockerfile` (assume this includes all production secrets, since this has been the documented deployment path). Related: SEC-006.
  - Owner: Platform/Infra engineering. Complexity: Medium (rotation + a coordinated re-encryption migration for `MERCHANT_WEBHOOK_SECRET_ENCRYPTION_KEY`). Dependencies: none — can start immediately in parallel with the code fix below.

### Within 72 Hours
- **SEC-001 / SEC-006**: Restructure the `Dockerfile` to a multi-stage build that never bakes secrets into `ENV`/image layers (see secure pattern in SEC-001). Requires first making any build-time secret-dependent module initialization (e.g., `src/lib/auth/server.ts`'s eager `Pool` construction) lazy enough that `bun run build` succeeds without real secret values.
  - Owner: Platform/Infra + backend engineering (for the lazy-init refactor). Complexity: Medium. Required regression tests: CI step asserting no secret-shaped values in `docker history`; confirm `/api/health` and worker startup logs still succeed end-to-end against a rebuilt image. Operational risk: must be sequenced with the secret rotation above (rotate before or immediately after cutting over, not before the new build is verified working).
- **SEC-002**: Add global `X-Frame-Options`/CSP `frame-ancestors` headers via `next.config.ts`.
  - Owner: Frontend/platform engineering. Complexity: Small. Required regression tests: Playwright header-presence assertion.

### Within One Week
- **SEC-003**: Consolidate `getClientIp`/`readSourceIp` into one shared, tested helper prioritizing `X-Real-IP` first, used consistently by `rate-limit.ts`, `auth/server.ts`, and the Alchemy webhook route.
  - Owner: Backend engineering. Complexity: Small.
- Close the CI `--ignore-scripts` inconsistency (add it to the CI `bun install` step to match the Dockerfile).
  - Owner: Platform engineering. Complexity: Small.

### Within One Month
- **SEC-004**: Add magic-byte validation to logo uploads as defense-in-depth (already mitigated by serving-side CSP; this is hardening, not urgent).
  - Owner: Backend engineering. Complexity: Small.
- **SEC-005**: Define and communicate a sunset timeline for the legacy `outpay_<env>_...` API key format.
  - Owner: Product/backend engineering. Complexity: Small (identification + comms) to Medium (if forced rotation tooling is needed).
- Complete `DEPLOYMENT.md`'s open backup/restore "Verification record" — this is explicitly called out in the repository's own deployment doc as a launch prerequisite ("T-48 is an operational prerequisite before real merchant volume") and remains templated/unfilled as of this review.
  - Owner: Infra/on-call owner named in `DEPLOYMENT.md`. Complexity: Medium (requires an actual scratch-restore drill).

### Hardening Backlog
- Add a non-root `USER` to the final container image.
- Pin GitHub Actions to immutable commit SHAs rather than major-version tags.
- Document a secret-rotation runbook (directly motivated by SEC-001's remediation).
- Consider adding `Referrer-Policy`/`Permissions-Policy`/HSTS headers globally alongside the SEC-002 fix, as general hardening beyond the specific clickjacking gap.

---

## Verification and Regression-Test Plan

For each finding above, the "Remediation" section includes an inline Verification/Regression-test subsection. In aggregate, before closing this report:
1. Rebuild the Docker image after the SEC-001/SEC-006 fix and confirm via `docker history --no-trunc` and `docker inspect` that no secret-shaped environment values are present.
2. Confirm `/api/health`, payment-worker startup log line (`Payment listener worker started`), reconciler startup log line, and webhook-worker startup log line all still succeed against the rebuilt image, per `DEPLOYMENT.md`'s existing manual-verification checklist.
3. Confirm rotated secrets are live in all four Railway services simultaneously (a partial rotation would break inter-service consistency, e.g. mismatched `MERCHANT_WEBHOOK_SECRET_ENCRYPTION_KEY` between web and webhook-worker).
4. Add the SEC-002 Playwright header-assertion test and confirm it fails against the pre-fix build and passes post-fix.
5. Re-run this audit's manual sampling against the diff of the above changes only (targeted re-review, not a full re-audit) to confirm no regression was introduced.

---

## Recommended Security Tests

- Automated: Playwright assertions for security headers (SEC-002) on the checkout/dashboard/admin routes.
- Automated: a CI or pre-release script that fails the build if `docker history`/`docker inspect` on the built image contains any of the known secret-variable names with a non-empty value.
- Manual/periodic: the scratch-restore drill already specified in `DEPLOYMENT.md` (not security-specific, but directly relevant to incident-response readiness).
- Manual/periodic: attempt to frame the checkout page from an external test origin after the SEC-002 fix ships, to confirm real browser enforcement (not just header presence).

---

## Security Hardening Checklist

- [ ] SEC-001: Secrets removed from Docker build ARG/ENV; multi-stage build adopted
- [ ] SEC-001: All potentially-exposed secrets rotated
- [ ] SEC-002: Global frame/CSP headers added
- [ ] SEC-003: Shared, hardened `getClientIp` helper adopted everywhere
- [ ] SEC-004: Magic-byte validation added to logo uploads
- [ ] SEC-005: Legacy API key format sunset plan published
- [ ] SEC-006: Non-root container user set
- [ ] CI `bun install` uses `--ignore-scripts` to match the Dockerfile
- [ ] GitHub Actions pinned to commit SHAs
- [ ] `DEPLOYMENT.md` backup/restore verification record completed
- [ ] Secret-rotation runbook documented

---

## Open Questions

- **Better Auth session-token mechanism**: confirm whether `BETTER_AUTH_SECRET` exposure (via SEC-001) alone is sufficient to forge valid sessions, or whether Better Auth's session model requires an additional per-session server-side lookup that would limit this — this affects how urgently SEC-001's rotation must be sequenced relative to a potential live-session-invalidation step.
- **Railway build-arg forwarding confirmation**: this report treats Railway's documented behavior of forwarding service variables as Docker build args as established, based on the operator instructions in this repository's own `DEPLOYMENT.md` (which requires exactly these variables to be set on `outpay-web` for the app to function) combined with Railway's publicly documented Dockerfile-build behavior. The audit team recommends the operator directly confirm this against the live Railway project's build logs (a build log line showing `--build-arg` invocations, or the absence thereof) to close out any residual doubt before finalizing SEC-001's severity/urgency.
- **Live Railway network topology**: is Postgres/Redis actually private-only in the current production project, matching `DEPLOYMENT.md`'s intent? Not verifiable from the repository.

---

## Limitations

- **This is a source-code review, not a penetration test.** No live requests were sent to any deployed environment; no dynamic testing, fuzzing, or authenticated live-session testing was performed.
- **Background-agent infrastructure instability during this session**: this audit was originally planned to run five parallel specialist research passes (auth/authz; API input-validation/business-logic; webhooks/blockchain/workers; database/crypto/storage/infra; frontend/dependencies). Three of the five encountered repeated stalls/dropped-connection failures in the background-execution environment and did not produce complete independent reports; the lead reviewer performed direct manual review of all five areas in their place. The surviving partial output from the affected agents was consistent with the lead reviewer's own findings wherever both existed, giving moderate additional confidence, but this report reflects primarily one reviewer's direct-inspection pass rather than five independently cross-checked passes as originally planned. **A second independent review pass is recommended**, particularly for the ~30 API route handlers and ~40 files not individually cited by file path in this report.
- **`design-system/` was not reviewed** — its directory permissions on the reviewing machine (`drwx------`) prevented listing/reading its contents in this session.
- **Full transitive-dependency CVE sweep was not performed.** Targeted research covered `better-auth` (auth-critical) and `next` (framework-critical) against their exact locked versions; `viem`, `bullmq`, `ioredis`, `kysely`, `pg`/`postgres`, `pino`, `zod`, and their transitive trees were not individually checked against live advisory databases in this session. No `npm audit`/`bun audit`/OSV-Scanner/Trivy/Gitleaks/Semgrep tooling was executed (not available in this environment); all findings are from manual code inspection plus the two targeted `WebSearch` lookups documented in Appendix D.
- **Live Railway/cloud configuration cannot be verified from a repository-only review** — network exposure, IAM policy scope on the AWS/Tigris credentials, actual backup/PITR configuration, and whether Postgres/Redis are genuinely private-only are all dashboard-level settings outside this audit's reach. `DEPLOYMENT.md`'s own "Verification record" table documents this same gap and is explicitly unfilled as of this review.
- **Not every one of the ~30 API route handlers and ~40 library files in `src/lib/dashboard/server.ts` (4,736 lines) and `src/lib/admin/server.ts` (1,049 lines) was read in full line-by-line.** A representative, risk-prioritized sample (weighted toward money-movement, authentication, and cross-tenant-access-relevant functions) was read in depth; the remainder was reviewed by function signature/structure and targeted grep, consistent with the methodology described above. No indication of a different pattern from the sampled functions was found in the unsampled remainder, but this is not the same guarantee as a full line-by-line read.
- **`remotion/` and `social-media/` were confirmed to be non-runtime marketing/video-asset tooling but were not deeply audited**, on the judgment that they are outside the payment-processing trust boundary; this judgment was not independently double-checked by a second reviewer.
- **Smart-contract/Web3 findings are necessarily limited by architecture, not audit depth**: this review confirms no on-chain program code exists to audit, per the explicit non-custodial, direct-wallet-settlement MVP design documented in `ARCHITECTURE.md`.

---

## Appendix A: Finding Index

| ID | Title | Severity |
| --- | --- | --- |
| SEC-001 | Production secrets baked into Docker image via build ARG→ENV | High |
| SEC-002 | Missing clickjacking protection on customer payment page | Medium |
| SEC-003 | Inconsistent client-IP trust order for rate-limit scoping | Low |
| SEC-004 | Logo upload validates only client-declared Content-Type | Informational |
| SEC-005 | Legacy API key format still accepted | Informational |
| SEC-006 | Single-stage Docker image ships full source/devDependencies | Informational |

---

## Appendix B: Dependency Advisory Matrix

| Package | Installed Version | Advisory | Severity | Reachable | Exploitable | Recommended Version | Evidence |
| --- | ---: | --- | ---: | --- | --- | --- | --- |
| `better-auth` | 1.6.23 (confirmed in `bun.lock`) | CVE-2026-53516 (OAuth auto-link account takeover), CVE-2026-53513 (SSO-plugin SSRF, CVSS 9.6), CVE-2026-45337 (device-authorization bypass), CVE-2026-53514 (org-plugin invitation issue), CVE-2026-53512/53517/53518 (OAuth token-family/refresh races) | Critical (as published) | **No** — vulnerable plugins (`sso`, `deviceAuthorization`, `organization`, `oidc-provider`, `mcp`) are not enabled in `src/lib/auth/index.ts` | **No** | N/A — already ≥ fixed version (1.6.11) | `bun.lock:409` shows `better-auth@1.6.23`; `src/lib/auth/index.ts` plugin config reviewed directly |
| `next` | 16.2.10 | CVE-2025-29927 (middleware `x-middleware-subrequest` authorization bypass, CVSS 9.1) — historical, fixed well before this major version line | Critical (as published, historical) | Not applicable to installed version | **No** — additionally, `src/proxy.ts` is explicitly not the authorization boundary; every protected server function independently re-verifies the session (see Authentication Review) | Current | Version confirmed in `package.json`; architectural defense-in-depth confirmed by direct code review |
| `viem` | 2.x (unpinned minor/patch: `"2"`) | None identified in this session's research | — | — | — | Consider pinning more tightly (`^2.x.y`) for build reproducibility | `package.json` |
| `bullmq`, `ioredis`, `kysely`, `pg`, `postgres`, `pino`, `zod` | Various (see `package.json`) | Not researched in this session | Unknown | Unknown | Unknown | Run `bun audit`/OSV-Scanner as a follow-up | Not covered — see Limitations |

---

## Appendix C: Files and Components Reviewed

Representative, risk-prioritized list (not exhaustive — see Limitations):

- `ARCHITECTURE.md`, `DEPLOYMENT.md`, `DATABASE_SCHEMA.md`, `AGENTS.md`, `CLAUDE.md`, `README.md`
- `src/lib/auth/index.ts`, `server.ts`, `api-key.ts`, `cookies.ts`, `request.ts`, `client.ts`
- `src/proxy.ts`
- `src/lib/dashboard/server.ts` (sampled in depth: `getMerchantContext`, `deactivateCheckout`, `replacePrimaryWallet`, `revokeApiKey`, `uploadStoreLogo`, `createDashboardCheckout`, and surrounding structure)
- `src/lib/admin/server.ts` (`requireAdmin`, `isAdminAccessGranted`)
- `src/lib/wallet/verify-signature.ts`
- `src/lib/webhooks/secrets.ts`, `sign.ts`
- `src/lib/providers/alchemy.ts`, `provider-router.ts`
- `src/lib/payments/match-payment.ts` (full read)
- `src/lib/api/public.ts`
- `src/lib/storage/tigris.ts`, `logo-policy.ts`
- `src/lib/security/rate-limit.ts`
- `src/lib/validation/routes.ts`
- `src/lib/legal/markdown.ts`
- `src/components/seo/JsonLd.tsx`
- `src/app/api/**` route handlers (sampled: checkouts, admin/merchants, settings/payout-wallet, v1/checkouts, v1/checkouts/[id], store-logo/[assetId], developers/api-keys/[id], contact, internal/provider-webhooks/alchemy)
- `src/app/checkout/[id]/page.tsx`, `src/views/CustomerCheckout.tsx`
- `Dockerfile`, `.dockerignore`, `docker-compose.test.yml`, `railway.json` (and sibling worker configs)
- `.github/workflows/ci.yml`
- `.env.example`, `.gitignore`, `package.json`, `bun.lock` (targeted sections)
- `scripts/db/clear.ts`

---

## Appendix D: Tools and Commands Used

- `Read`/`Grep`/`Glob`-equivalent direct file inspection (primary method throughout)
- `git status`, `git log`, `git ls-files` (secret-tracking history check)
- `WebSearch`: `better-auth npm security advisory CVE 2026`; `Next.js CVE-2025 middleware authorization bypass advisory`
- No automated SAST/dependency-scanning tooling (Semgrep, CodeQL, Bandit, `npm audit`/`bun audit`, Trivy, Grype, OSV-Scanner, Gitleaks, TruffleHog, Checkov, tfsec, Hadolint, ShellCheck, Snyk) was available/executed in this environment; all findings are from manual review plus the two `WebSearch` queries above.

---

## Appendix E: External References

- [CVE-2026-53516: Better Auth account takeover via OAuth auto-link to unverified email](https://advisories.gitlab.com/npm/better-auth/CVE-2026-53516/)
- [CVE-2026-53513: Better Auth SSRF (SSO plugin), CVSS 9.6](https://securityonline.info/better-auth-ssrf-cve-2026-53513/)
- [CVE-2026-45337: Better Auth device-authorization bypass](https://advisories.gitlab.com/npm/better-auth/CVE-2026-45337/)
- [CVE-2026-53514: Better Auth organization-plugin invitation issue](https://advisories.gitlab.com/npm/better-auth/CVE-2026-53514/)
- [CVE-2026-53512: Better Auth OAuth refresh-token replay](https://advisories.gitlab.com/npm/better-auth/CVE-2026-53512/)
- [CVE-2026-53517 / CVE-2026-53518: Better Auth OAuth token-family race conditions](https://advisories.gitlab.com/npm/better-auth/CVE-2026-53517/)
- [CVE-2025-29927: Next.js Middleware Authorization Bypass — Datadog Security Labs](https://securitylabs.datadoghq.com/articles/nextjs-middleware-auth-bypass/)
- [CVE-2025-29927 — GitHub Advisory Database](https://github.com/advisories/GHSA-f82v-jwr5-mffw)
- OWASP Clickjacking Defense Cheat Sheet (general reference for SEC-002's remediation pattern)
- OWASP Top 10 (2021) — A02 Cryptographic Failures, A05 Security Misconfiguration (severity/category framing used throughout)
