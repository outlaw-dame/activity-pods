# Build tooling stays in the builder. Refresh the Node candidate digest after
# the pending security release; the runtime uses the same reviewed base.
FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS builder
WORKDIR /app/frontend
RUN apk add --no-cache autoconf bash libtool automake python3 py3-pip alpine-sdk openssh-keygen yarn
COPY frontend/package.json frontend/yarn.lock ./
RUN yarn install --frozen-lockfile && yarn cache clean
# Preserve the already exercised static server; only its runtime tree is copied.
RUN yarn global add serve@14.2.8 && mkdir -p /opt/frontend-serve && \
    cp -a "$(yarn global dir)/node_modules" /opt/frontend-serve/node_modules
COPY frontend ./
RUN yarn run build

FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400
WORKDIR /app/frontend
# The application is a compiled static bundle, not a development server.
# No package manager, project dependencies or compiler is needed at runtime.
# Pick up Alpine fixes released after the base image (Grype CVE-2026-38753 busybox).
RUN apk upgrade --no-cache \
    && rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx \
    /usr/local/bin/yarn /usr/local/bin/yarnpkg /opt/yarn-v*
COPY --from=builder --chown=node:node /app/frontend/build ./build
COPY --from=builder /opt/frontend-serve/node_modules /opt/frontend-serve/node_modules
COPY --chmod=755 docker/docker-entrypoint.sh ./docker-entrypoint.sh
USER node
EXPOSE 5001
ENTRYPOINT ["/app/frontend/docker-entrypoint.sh"]
CMD ["sh", "-c", "exec node /opt/frontend-serve/node_modules/.bin/serve -s build -l \"${PORT:-5001}\""]
