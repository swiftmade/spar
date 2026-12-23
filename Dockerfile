# syntax=docker/dockerfile:1
# spar-scan, the site scanner spar runs against verified domains: a static Go binary.
FROM golang:1.26-alpine AS scanner
WORKDIR /src
COPY scanner/go.mod scanner/go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY scanner/ ./
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/spar-scan ./cmd/spar-scan
# The licenses of Go and of the libraries that end up inside it.
RUN --mount=type=cache,target=/go/pkg/mod set -e; \
    mkdir -p "/out/licenses/go@$(go env GOVERSION | sed s/go//)" && cp /usr/local/go/LICENSE /out/licenses/go@*/; \
    go version -m /out/spar-scan | awk '$1 == "dep" { print $2, $3 }' | while read -r path version; do \
      mkdir -p "/out/licenses/$path@$version"; cp "$(go list -m -f '{{.Dir}}' "$path")"/LICENSE* "/out/licenses/$path@$version/"; \
    done

FROM node:24-slim AS build
# better-sqlite3 compiles from source when no prebuilt binary matches; only the build stage needs the toolchain.
RUN apt-get update && apt-get install -y --no-install-recommends python3 make g++ && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN corepack enable && corepack install
COPY apps/server/package.json apps/server/
COPY apps/web/package.json apps/web/
RUN --mount=type=cache,id=pnpm,target=/root/.local/share/pnpm/store pnpm install --frozen-lockfile
COPY . .
COPY --from=scanner /out/licenses /go-licenses
RUN pnpm -r build \
 && pnpm --filter @spar/server deploy --prod --legacy /out/server \
 && node scripts/open-source.mjs --go /go-licenses --out /out/server/open-source.json --text /out/THIRD_PARTY_LICENSES.txt

FROM node:24-slim
ENV NODE_ENV=production
# spar-scan verifies certificates against the system's CA bundle (Node carries its own).
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=scanner /out/spar-scan /usr/local/bin/spar-scan
WORKDIR /app
COPY --from=build /out/server ./server
COPY --from=build /out/THIRD_PARTY_LICENSES.txt /src/LICENSE ./
# The server finds the UI at ../../web/dist from its own dist folder, and keeps data in /data by default.
COPY --from=build /src/apps/web/dist ./web/dist
RUN mkdir -p /data && chown node:node /data
USER node
VOLUME /data
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||3000)+'/api/health').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"
CMD ["node", "server/dist/main.js"]
