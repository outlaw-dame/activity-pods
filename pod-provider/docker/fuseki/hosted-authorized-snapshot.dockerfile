# Nonactivated acquisition execution image. No package installation.
ARG NODE_IMAGE=node@sha256:4e5e4d771c83a7427bf92fa7706b43a3bb0e0374ff2583319a4af2e46e05e694
FROM ${NODE_IMAGE} AS node
FROM paper-fuseki-hosted-native:ci
ARG NODE_IMAGE
COPY --from=node /usr/local/bin/node /usr/local/bin/node
# Keep the Node C++ runtime private; never replace the Jena/JVM libraries.
COPY --from=node /usr/lib/libstdc++.so.6 /opt/paper/node-lib/libstdc++.so.6
COPY --from=node /usr/lib/libgcc_s.so.1 /opt/paper/node-lib/libgcc_s.so.1
RUN printf '%s\n' "$NODE_IMAGE" | grep -Eq '^(docker.io/library/)?node@sha256:[a-f0-9]{64}$' && LD_LIBRARY_PATH=/opt/paper/node-lib /usr/local/bin/node --version
WORKDIR /app/backend
COPY backend/utils/paper-release-mode.js ./utils/
COPY backend/candidates/atproto-signed-repo-proof/dataset-claim-codec.mjs backend/candidates/atproto-signed-repo-proof/authorized-snapshot-execution.mjs backend/candidates/atproto-signed-repo-proof/authorized-snapshot-once.mjs ./candidates/atproto-signed-repo-proof/
RUN chmod -R a-w /app/backend && test ! -e /app/backend/node_modules
ENTRYPOINT ["/usr/bin/env","-i","NODE_ENV=production","LD_LIBRARY_PATH=/opt/paper/node-lib","/usr/local/bin/node","/app/backend/candidates/atproto-signed-repo-proof/authorized-snapshot-once.mjs"]
CMD []
