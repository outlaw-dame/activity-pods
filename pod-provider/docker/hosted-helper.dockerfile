# Nonactivated, dedicated hosted helper image. Build context: pod-provider.
# The release operator must supply a reviewed official Node image digest.
ARG NODE_IMAGE=node:22-alpine
FROM ${NODE_IMAGE} AS dependencies
ARG NODE_IMAGE
RUN printf '%s\n' "$NODE_IMAGE" | grep -Eq '^(docker.io/library/)?node(:[A-Za-z0-9._-]+)?@sha256:[a-f0-9]{64}$'
WORKDIR /build
COPY backend/candidates/atproto-signed-repo-proof/package.json backend/candidates/atproto-signed-repo-proof/package-lock.json ./proof/
RUN npm ci --prefix proof --omit=dev --ignore-scripts --no-audit --no-fund
COPY backend/package-lock.json ./backend-lock.json
COPY backend/scripts/paper-hosted-image-dependencies.cjs ./prepare.cjs
# Derive the exact runtime PG dependency closure from the existing proof
# lock. Fetch only the locked SemApps tarball, validate its SRI and extract
# the reviewed static template instead of installing the whole provider.
RUN node prepare.cjs

FROM ${NODE_IMAGE} AS runtime
RUN apk add --no-cache python3 \
    && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /opt/yarn* \
    && rm -f /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /usr/local/bin/yarn /usr/local/bin/yarnpkg \
    && test ! -e /usr/local/lib/node_modules/npm
WORKDIR /app/backend
COPY --from=dependencies /build/runtime/node_modules ./node_modules
COPY backend/utils/paper-release-mode.mts backend/utils/paper-postgres-tls.mts backend/utils/paper-deployment-scope.mts backend/utils/paper-hosted-helper-config.mts backend/utils/paper-hosted-helper-transport.mts backend/utils/paper-hosted-peer-channel.mts ./utils/
COPY backend/services/utils/atproto-account-coordinator-client.mts backend/services/utils/atproto-dataset-admin-delegation.mts backend/services/utils/disposable-provider-identity.mts ./services/utils/
COPY backend/candidates/atproto-signed-repo-proof/account-reservation-authority.mjs backend/candidates/atproto-signed-repo-proof/account-reservation-issuer.mjs backend/candidates/atproto-signed-repo-proof/dataset-claim-codec.mjs backend/candidates/atproto-signed-repo-proof/dataset-native-claim-wire.mjs ./candidates/atproto-signed-repo-proof/
COPY backend/candidates/atproto-signed-repo-proof/hosted-rpc-codec.mjs backend/candidates/atproto-signed-repo-proof/hosted-private-resolver.mjs backend/candidates/atproto-signed-repo-proof/hosted-claim-issuer-protocol.mjs backend/candidates/atproto-signed-repo-proof/hosted-coordinator-protocol.mjs backend/candidates/atproto-signed-repo-proof/hosted-dataset-protocol.mjs ./candidates/atproto-signed-repo-proof/
COPY backend/candidates/atproto-signed-repo-proof/hosted-peer-https.mjs backend/candidates/atproto-signed-repo-proof/hosted-issuer-https.mjs backend/candidates/atproto-signed-repo-proof/hosted-fuseki-provisioning.mjs backend/candidates/atproto-signed-repo-proof/hosted-helper-runtime.mjs ./candidates/atproto-signed-repo-proof/
COPY backend/candidates/atproto-signed-repo-proof/hosted-start-issuer.mjs backend/candidates/atproto-signed-repo-proof/hosted-start-coordinator.mjs backend/candidates/atproto-signed-repo-proof/hosted-start-dataset-admin.mjs backend/candidates/atproto-signed-repo-proof/hosted-reconcile-once.mjs ./candidates/atproto-signed-repo-proof/
COPY backend/scripts/paper-hosted-railway-launch.py ./scripts/
# Code and dependencies are root-owned, read-only for the runtime UID.
RUN chmod -R go-w /app/backend && test "$(id -u node)" = 1000 && test "$(id -g node)" = 1000
USER 1000:1000
ENTRYPOINT ["/usr/bin/python3","-I","-S","/app/backend/scripts/paper-hosted-railway-launch.py"]
CMD ["unconfigured"]
