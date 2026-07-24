# syntax=docker/dockerfile:1

# Shared runtime image for the web service and all Bun worker services.
# Railway overrides the process command per service; keeping one image
# prevents the worker services from drifting from the web service's
# dependency set.
#
# Multi-stage build: the `builder` stage compiles the Next.js app with the
# full dependency set (including devDependencies needed for the
# TypeScript/Tailwind build step). The `runner` stage receives only the
# built output, production-only dependencies, and the application source the
# Bun workers need (they execute `.ts` files directly at runtime, not a
# bundled artifact) — and never receives any secret value. Secrets are
# injected exclusively at container runtime via Railway's environment
# variables, never baked into the image, so an image that is pulled or
# inspected (registry access, CI artifact, old image history) cannot leak
# production credentials the way a single-stage ARG/ENV build did.

FROM oven/bun:1.3.14 AS builder
WORKDIR /app

COPY package.json bun.lock ./
RUN bun install --frozen-lockfile --ignore-scripts

COPY . .
RUN bun run build

FROM oven/bun:1.3.14 AS runner
WORKDIR /app
ENV NODE_ENV=production

# oven/bun images already ship a non-root `bun` user (uid/gid 1000); reuse it
# instead of provisioning a new one.
COPY package.json bun.lock ./
RUN bun install --frozen-lockfile --production --ignore-scripts

# Next.js `start` serves the compiled output in .next/ and public/, but
# still reads next.config.ts at server startup (for config such as security
# headers). The Bun worker services (payment-listener, reconciler,
# webhook-dispatcher, provider-health, alerts) and the db:migrate/db:status
# release-step scripts execute their .ts source directly, so the runtime
# image also needs src/, workers/, scripts/, and db/ — not just the Next.js
# build artifacts.
COPY --from=builder --chown=bun:bun /app/.next ./.next
COPY --from=builder --chown=bun:bun /app/public ./public
COPY --from=builder --chown=bun:bun /app/next.config.ts ./next.config.ts
COPY --from=builder --chown=bun:bun /app/tsconfig.json ./tsconfig.json
COPY --from=builder --chown=bun:bun /app/bun-env.d.ts ./bun-env.d.ts
COPY --from=builder --chown=bun:bun /app/src ./src
COPY --from=builder --chown=bun:bun /app/workers ./workers
COPY --from=builder --chown=bun:bun /app/scripts ./scripts
COPY --from=builder --chown=bun:bun /app/db ./db

RUN chown -R bun:bun /app/node_modules
USER bun

CMD ["bun", "run", "start"]
