# Nonactivated acquisition execution image. No package installation.
ARG NODE_IMAGE
FROM ${NODE_IMAGE} AS node
FROM paper-fuseki-hosted-native:ci
ARG NODE_IMAGE
COPY --from=node /usr/local/bin/node /usr/local/bin/node
RUN printf '%s\n' "$NODE_IMAGE" | grep -Eq '^(docker.io/library/)?node@sha256:[a-f0-9]{64}$' && /usr/local/bin/node --version
WORKDIR /app/backend
COPY backend/utils/paper-release-mode.js ./utils/
COPY backend/candidates/atproto-signed-repo-proof/dataset-claim-codec.mjs backend/candidates/atproto-signed-repo-proof/authorized-snapshot-execution.mjs backend/candidates/atproto-signed-repo-proof/authorized-snapshot-once.mjs ./candidates/atproto-signed-repo-proof/
RUN chmod -R a-w /app/backend && test ! -e /app/backend/node_modules
ENTRYPOINT ["/usr/bin/env","-i","NODE_ENV=production","/usr/local/bin/node","/app/backend/candidates/atproto-signed-repo-proof/authorized-snapshot-once.mjs"]
CMD []
