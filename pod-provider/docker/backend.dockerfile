# Reviewed candidate base; refresh after the pending December Node security release.
FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS builder

RUN node -v
RUN npm -v

WORKDIR /app/backend

RUN apk add --update --no-cache autoconf bash libtool automake python3 py3-pip alpine-sdk openssh-keygen yarn nano

# Preserve the existing PM2 supervisor in the first runtime candidate.
RUN yarn global add pm2@7.1.4 \
    && mkdir -p /opt/pod-supervisor \
    && cp -a "$(yarn global dir)/node_modules" /opt/pod-supervisor/node_modules \
    && test -f /opt/pod-supervisor/node_modules/pm2/bin/pm2-runtime \
    && yarn cache clean

ADD docker/ecosystem.config.js /app/backend

# Install packages first so that Docker doesn't run `yarn install` if the packages haven't changed.
# The APDM/ADSP SemApps compatibility patchers and the oidc-provider Solid-OIDC patcher (every script in the
# postinstall chain, and the local helpers they require) must be present before dependency installation so
# production images patch the exact pinned artifacts and fail closed if their reviewed contracts drift.
# tests/docker-postinstall-patchers.test.ts checks this list against package.json.
# See https://making.close.com/posts/reduce-docker-image-size
ADD backend/package.json /app/backend
ADD backend/yarn.lock /app/backend
ADD backend/scripts/lib/semapps-dist-patch.js /app/backend/scripts/lib/semapps-dist-patch.js
ADD backend/scripts/patch-semapps-activitypub-local-delivery.js /app/backend/scripts/patch-semapps-activitypub-local-delivery.js
ADD backend/scripts/patch-semapps-activitypub-local-delivery-phase9.js /app/backend/scripts/patch-semapps-activitypub-local-delivery-phase9.js
ADD backend/scripts/patch-semapps-ldp-local-registry-bootstrap.js /app/backend/scripts/patch-semapps-ldp-local-registry-bootstrap.js
ADD backend/scripts/patch-semapps-ldp-special-endpoint-race.js /app/backend/scripts/patch-semapps-ldp-special-endpoint-race.js
ADD backend/scripts/patch-semapps-solid-bootstrap-ordering.js /app/backend/scripts/patch-semapps-solid-bootstrap-ordering.js
ADD backend/scripts/patch-semapps-ldp-single-resource-wait.js /app/backend/scripts/patch-semapps-ldp-single-resource-wait.js
ADD backend/scripts/patch-semapps-jsonld-distributed-context-cache.js /app/backend/scripts/patch-semapps-jsonld-distributed-context-cache.js
ADD backend/scripts/patch-semapps-ontologies-distributed-cache.js /app/backend/scripts/patch-semapps-ontologies-distributed-cache.js
ADD backend/scripts/patch-semapps-jsonld-distributed-locality.js /app/backend/scripts/patch-semapps-jsonld-distributed-locality.js
ADD backend/scripts/patch-semapps-ldp-distributed-semantic-locality.js /app/backend/scripts/patch-semapps-ldp-distributed-semantic-locality.js
ADD backend/scripts/patch-semapps-activitypub-inbox-side-effects.js /app/backend/scripts/patch-semapps-activitypub-inbox-side-effects.js
ADD backend/scripts/patch-semapps-sync-create-reuse-dataset.js /app/backend/scripts/patch-semapps-sync-create-reuse-dataset.js
ADD backend/scripts/patch-semapps-activitypub-combined-local-write.js /app/backend/scripts/patch-semapps-activitypub-combined-local-write.js
ADD backend/scripts/patch-semapps-ldp-tag-before-created-event.js /app/backend/scripts/patch-semapps-ldp-tag-before-created-event.js
ADD backend/scripts/patch-semapps-ldp-sparql-terms.js /app/backend/scripts/patch-semapps-ldp-sparql-terms.js
ADD backend/scripts/patch-semapps-one-write-per-item.js /app/backend/scripts/patch-semapps-one-write-per-item.js
ADD backend/scripts/patch-semapps-audience-rights-one-write.js /app/backend/scripts/patch-semapps-audience-rights-one-write.js
ADD backend/scripts/patch-semapps-activitypub-inbound-combined-write.js /app/backend/scripts/patch-semapps-activitypub-inbound-combined-write.js
ADD backend/scripts/patch-semapps-activitypub-remote-federation.js /app/backend/scripts/patch-semapps-activitypub-remote-federation.js
ADD backend/scripts/patch-semapps-rfc9421-signatures.js /app/backend/scripts/patch-semapps-rfc9421-signatures.js
ADD backend/scripts/patch-semapps-activitypub-embed-answered-follow.js /app/backend/scripts/patch-semapps-activitypub-embed-answered-follow.js
ADD backend/scripts/patch-semapps-activitypub-collection-unreadable-remote-items.js /app/backend/scripts/patch-semapps-activitypub-collection-unreadable-remote-items.js
ADD backend/scripts/patch-semapps-activitypub-keep-object-audience.js /app/backend/scripts/patch-semapps-activitypub-keep-object-audience.js
ADD backend/scripts/patch-semapps-middlewares-content-type-params.js /app/backend/scripts/patch-semapps-middlewares-content-type-params.js
ADD backend/scripts/patch-node-fetch-user-agent.js /app/backend/scripts/patch-node-fetch-user-agent.js
ADD backend/scripts/patch-semapps-solid-webhook-keep-channel.js /app/backend/scripts/patch-semapps-solid-webhook-keep-channel.js
ADD backend/scripts/patch-domutils-v3-names.js /app/backend/scripts/patch-domutils-v3-names.js
ADD backend/scripts/patch-oidc-provider-solid-token.js /app/backend/scripts/patch-oidc-provider-solid-token.js
ADD backend/scripts/patch-oidc-provider-rotate-order.js /app/backend/scripts/patch-oidc-provider-rotate-order.js
RUN yarn install --frozen-lockfile --non-interactive && yarn cache clean

ADD backend /app/backend

# Fresh runtime: do not copy compilers, apk build dependencies or npm/Yarn.
FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS runtime
WORKDIR /app/backend
# Preserve shell, key-generation, Git/SSH and Python compatibility during
# the first candidate. Prove application startup before removing more tools.
# Grype CVE-2026-119170: refuse the vulnerable 3.14.10-r1 runtime package.
# APK resolves the matching Python subpackages together; fail closed if the
# reviewed Alpine repository cannot supply the fixed minimum.
# Pick up Alpine fixes released after the base image (Grype CVE-2026-38753 busybox, CVE-2026-119586 sqlite-libs).
RUN apk upgrade --no-cache \
    && apk add --no-cache bash openssh-keygen openssh-client-default git 'python3>=3.14.11-r0' \
    && python3 -c 'import sys; assert sys.version_info >= (3, 14, 11), sys.version' \
    && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /opt/yarn* \
    && rm -f /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /usr/local/bin/yarn /usr/local/bin/yarnpkg \
    && ln -s /opt/pod-supervisor/node_modules/pm2/bin/pm2-runtime /usr/local/bin/pm2-runtime
COPY --from=builder /opt/pod-supervisor /opt/pod-supervisor
COPY --from=builder /app/backend /app/backend
# Keep the existing runtime UID and volume ownership contract in this proof.
# Non-root conversion requires separate persistent-data acceptance.
# Uploaded files live on the persistent volume, not in the image layer
# (utils/persistent-uploads.mts links ./uploads there at startup).
ENV POD_UPLOADS_DIR=/data/uploads
EXPOSE 3000

CMD [ "pm2-runtime", "ecosystem.config.js" ]
