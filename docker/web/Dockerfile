# Build stage
#
# apko nodejs:24 rather than docker.io/node:24-bookworm: 97 MiB vs 390 MiB compressed. The CI
# chain's buildkitd runs --oci-worker-snapshotter=native, which copies rather than overlays, so
# the base size is paid again on every layer of this stage — and the resident footprint competes
# for the shared 14 GiB GC ceiling with the nine Go image builds (ocidex-5343).
FROM --platform=$BUILDPLATFORM ghcr.io/pfenerty/apko-cicd/nodejs:24@sha256:f7895307865d9aefc95f5e69cb26432d7292304b94172f207627a851231f4004 AS build

# The apko image runs as uid 1001 (base/apko.yaml `run-as: nonroot`) with no HOME in its env, so
# npm would resolve its cache dir somewhere the mount below does not cover — the same trap the Go
# builder-base hit in ocidex-2j2. Root is safe here: this stage is discarded, and the shipped
# nginx stage still runs as uid 65532.
USER root
ENV HOME=/root \
    NPM_CONFIG_CACHE=/root/.npm

WORKDIR /app

COPY web/package.json web/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci

COPY web/ .
RUN npm run build

# Serve stage (labels injected via buildctl CLI flags, not Dockerfile)
#
# Static assets only — no reverse proxy. /api and /auth are routed to the API by
# the Gateway HTTPRoute in k8s, and by web/nginx.compose.conf under compose.
# Runs as UID 65532, hence 8080 rather than 80.
FROM cgr.dev/chainguard/nginx@sha256:d239032a6d1b60f24b60dc3366fcd4130e27b1a8f6c0c112c234b88db09755b9

COPY web/nginx.conf /etc/nginx/nginx.conf
COPY --from=build /app/dist /srv
# Third-party license texts for the bundled npm packages, written by rollup-plugin-license
# (web/vite.config.ts) and also served at /third-party-licenses.txt (ocidex-9rqq).
COPY --from=build /app/dist/third-party-licenses.txt /licenses/THIRD_PARTY_NOTICES
COPY LICENSE /licenses/LICENSE
# One package.json per bundled npm package (web/vite.config.ts), so an image scan
# catalogs the JS dependencies, not just nginx's apk packages. Outside /srv: not served.
COPY --from=build /app/build/bundled/node_modules /usr/share/ocidex-web/node_modules

EXPOSE 8080
