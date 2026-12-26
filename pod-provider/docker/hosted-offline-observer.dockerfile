# Nonactivated offline observer; no packages, SQL client or fixture signer.
ARG NODE_IMAGE
FROM ${NODE_IMAGE}
ARG NODE_IMAGE
RUN printf '%s\n' "$NODE_IMAGE" | grep -Eq '^(docker.io/library/)?node@sha256:[a-f0-9]{64}$' && \
    test "$(id -u node)" = 1000 && test "$(id -g node)" = 1000
WORKDIR /app/backend
COPY backend/utils/paper-release-mode.mts ./utils/
COPY backend/candidates/atproto-signed-repo-proof/dataset-claim-codec.mjs backend/candidates/atproto-signed-repo-proof/dataset-native-local-event.mjs backend/candidates/atproto-signed-repo-proof/dataset-signed-local-observation.mjs backend/candidates/atproto-signed-repo-proof/offline-local-observer.mjs backend/candidates/atproto-signed-repo-proof/offline-local-observer-once.mjs ./candidates/atproto-signed-repo-proof/
RUN chmod -R go-w /app/backend && test ! -e /app/backend/node_modules
USER 1000:1000
ENTRYPOINT ["/usr/bin/env","-i","NODE_ENV=production","/usr/local/bin/node","/app/backend/candidates/atproto-signed-repo-proof/offline-local-observer-once.mjs"]
CMD ["/input","/keys"]
