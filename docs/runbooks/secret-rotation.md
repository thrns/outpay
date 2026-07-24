# Runbook: Production secret rotation

This runbook covers rotating every credential Outpay's four Railway services
(`outpay-web`, `outpay-payment-worker`, `outpay-reconciler`,
`outpay-webhook-worker`) depend on. It exists because those secrets were, for
a period, baked into built Docker images via build `ARG`/`ENV` (see
`security-audit.md`, finding SEC-001) — any image built during that period
should be treated as having potentially exposed every secret listed below,
independent of whether the running containers were ever compromised. Follow
this runbook to rotate them, and re-run it any time a secret needs rotating
for routine hygiene or a suspected leak.

Only an authorized Railway project Admin/Owner (or an explicitly delegated
operator, per `DEPLOYMENT.md`'s recovery runbook) should perform a production
rotation. Do not paste live secret values into chat, tickets, or this
repository.

## Before you start

- Confirm the Dockerfile fix (multi-stage build, no secret `ARG`/`ENV`) is
  deployed to all four services. Rotating secrets against an image that still
  bakes them in defeats the purpose.
- Open an incident/change record for the rotation and note the start time.
- Have Railway dashboard access to all four services, plus the Alchemy,
  Resend, and Tigris/AWS consoles as needed for the specific secret you're
  rotating.

## Which services need which secret

| Secret | outpay-web | outpay-payment-worker | outpay-reconciler | outpay-webhook-worker |
| --- | :---: | :---: | :---: | :---: |
| `DATABASE_URL` (Postgres password) | ✓ | ✓ | ✓ | ✓ |
| `BETTER_AUTH_SECRET` | ✓ | – | – | – |
| `ALCHEMY_WEBHOOK_SIGNING_KEY` | ✓ | – | – | – |
| `ALCHEMY_BASE_RPC_URL` / `CHAINSTACK_BASE_RPC_URL` | ✓ | ✓ | ✓ | – |
| `MERCHANT_WEBHOOK_SECRET_ENCRYPTION_KEY` | ✓ | – | – | ✓ |
| `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` (Tigris) | ✓ | – | – | – |
| `RESEND_API_KEY` | ✓ | – | – | – |

A secret shared by multiple services must land on all of them in the same
change; a partial rollout leaves services disagreeing about the current
credential (see per-secret notes below for what breaks).

## `BETTER_AUTH_SECRET`

**Blast radius:** signs and validates every user session.

1. Generate a new value: `openssl rand -base64 32`.
2. Set it on `outpay-web` only (no other service uses it).
3. Redeploy `outpay-web`.
4. **Every existing session is invalidated immediately on rotation.** All
   signed-in users and merchants will be prompted to log in again. Do this
   during a low-traffic window and consider a heads-up notice.
5. Verify: sign in as a test account after the redeploy; confirm
   `getAuth()`/`getServerSession()` issue and validate new sessions correctly
   (`GET /api/health` staying `200` is necessary but not sufficient — actually
   sign in).

## `ALCHEMY_WEBHOOK_SIGNING_KEY`

**Blast radius:** verifies that inbound `/api/internal/provider-webhooks/alchemy`
deliveries genuinely came from Alchemy. A stale key here does not cause a
security gap — it fails closed — but it does silently stop payment detection.

1. In the Alchemy dashboard, roll the signing key for the configured Address
   Activity webhook (`ALCHEMY_NOTIFY_WEBHOOK_ID`).
2. Update `ALCHEMY_WEBHOOK_SIGNING_KEY` on `outpay-web` to the new value in
   the **same change** as step 1 — the app and Alchemy must agree at all
   times. There is no graceful dual-key transition; treat this as a
   synchronized cutover, not a rolling rotation.
3. Redeploy `outpay-web`.
4. Verify immediately: trigger or wait for a real webhook delivery and
   confirm it is accepted (`signature_valid = true` in
   `provider_events_raw`, no `ALCHEMY_SIGNATURE_INVALID` log entries). Set a
   short-lived alert on that error code during the cutover window — a
   mismatch here silently stops payment detection, not just logs an error.

## `MERCHANT_WEBHOOK_SECRET_ENCRYPTION_KEY`

**Blast radius:** the AES-256-GCM key protecting every merchant's stored
outbound-webhook signing secret (`src/lib/webhooks/secrets.ts`). This is the
one rotation that is a **data migration**, not a config change — existing
ciphertext was encrypted under the old key and cannot be decrypted with a new
one.

1. Generate a new 32-byte key, e.g. `openssl rand -base64 32`.
2. Write and dry-run a one-off re-encryption script that:
   - Connects to production Postgres read-only for the dry run.
   - For every `webhook_endpoints` row, calls `decryptWebhookSigningSecret`
     with the **current** key (read from `MERCHANT_WEBHOOK_SECRET_ENCRYPTION_KEY`
     as currently deployed), then `encryptWebhookSigningSecret` with the
     **new** key.
   - In dry-run mode, only reports the row count that would be re-encrypted
     and confirms every row decrypts successfully under the current key
     first — do not proceed if any row fails to decrypt.
3. Review the dry-run output (row count, zero decrypt failures).
4. During a maintenance window, run the script for real inside a single
   transaction (`BEGIN; ...; COMMIT;`), writing the new ciphertext for every
   row.
5. Deploy the new `MERCHANT_WEBHOOK_SECRET_ENCRYPTION_KEY` value to
   `outpay-web` **and** `outpay-webhook-worker` in the same change, and
   redeploy both together. A partial rollout means one service encrypts/signs
   with the new key while the other still expects the old one — outbound
   webhook signing will throw `WebhookSecretConfigurationError` (invalid
   auth tag) for every delivery attempted from the stale service until both
   are updated.
6. Verify: use the dashboard's "send test webhook" action
   (`queueTestWebhookDelivery`) for a real merchant endpoint and confirm
   successful delivery with a valid signature after cutover.

## `DATABASE_URL` (Postgres password)

**Blast radius:** full read/write access to every table.

1. Rotate the password via Railway's Postgres add-on credential rotation
   (or `ALTER ROLE ... PASSWORD ...` if managing it directly — prefer the
   Railway-managed rotation so the reference variable updates automatically).
2. If using Railway reference variables (`${{Postgres.DATABASE_URL}}`) on all
   four services as `DEPLOYMENT.md` specifies, the new password propagates
   automatically on next deploy — redeploy all four services to pick it up.
3. If any service has a copied (non-reference) `DATABASE_URL`, update it
   manually on that service — reference variables are strongly preferred
   specifically to avoid this failure mode.
4. Verify: `GET /api/health` returns `200` with `"database":{"status":"up"}`
   on `outpay-web`; check each worker's startup logs for a successful DB
   connection with no `ECONNREFUSED`/auth errors.

## `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` (Tigris)

**Blast radius:** read/write/delete access to the merchant-logo object
storage bucket.

1. Issue a new access key pair in the Tigris/storage console
   (console.storage.dev).
2. Update both variables on `outpay-web` (the only service that uses object
   storage).
3. Redeploy `outpay-web`.
4. Revoke the old key pair in the storage console once the new one is
   confirmed working.
5. Verify: upload a test store logo through the dashboard and confirm it
   renders via `/api/store-logo/[assetId]`.

## `RESEND_API_KEY`

**Blast radius:** ability to send email as the configured `OUTPAY_EMAIL_FROM`
sender.

1. Issue a new API key in the Resend dashboard.
2. Update `RESEND_API_KEY` on `outpay-web`.
3. Redeploy `outpay-web`.
4. Revoke the old key in Resend once confirmed.
5. Verify: trigger a password-reset email to a test account and confirm
   delivery.

## After any rotation

- Check Railway's build/image history retention for the affected service(s)
  and purge old image history if the platform supports it — an image built
  before the Task 1 Dockerfile fix may still contain the pre-rotation value
  baked in, independent of the running container.
- Record in the incident/change log: which secret(s), start/end time,
  operator, and verification evidence (log lines, test results) per step
  above. Do not record secret values themselves.
- If this rotation was prompted by a suspected leak (not routine hygiene),
  confirm whether any of the other secrets in this runbook need rotating too
  — a compromised build pipeline or registry credential could plausibly have
  exposed more than one.

See also: `DEPLOYMENT.md` for the full service/variable topology and the
database backup-and-restore runbook.
