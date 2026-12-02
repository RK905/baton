# syntax=docker/dockerfile:1.7
# ── build ──────────────────────────────────────────────────────────────
FROM node:22-alpine AS build
WORKDIR /src
RUN corepack enable
COPY pnpm-lock.yaml pnpm-workspace.yaml package.json tsconfig.base.json ./
COPY packages ./packages
COPY apps ./apps
RUN pnpm install --frozen-lockfile
RUN pnpm build
RUN pnpm --filter @geeksdobyte/baton-server deploy --prod --legacy /out

# ── runtime ────────────────────────────────────────────────────────────
FROM node:22-alpine AS runtime
ENV NODE_ENV=production PORT=8080
RUN apk add --no-cache tini && addgroup -S baton && adduser -S -G baton -u 10001 baton
WORKDIR /app
COPY --from=build --chown=root:root /out ./
USER 10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["/sbin/tini", "--", "node", "dist/main.js"]
CMD ["serve"]

LABEL org.opencontainers.image.source="https://github.com/RK905/baton" \
      org.opencontainers.image.description="Baton team server" \
      org.opencontainers.image.licenses="MIT"
