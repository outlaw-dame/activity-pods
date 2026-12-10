# Two stages: the compilers and Python that native modules need at install
# time stay in the build stage, so the image that runs carries only Node, the
# installed packages and the backend (fewer packages, fewer vulnerabilities to
# scan). Both stages use the same base, so native modules built in the first
# run in the second.
FROM node:22-alpine AS build

RUN node -v
RUN npm -v

WORKDIR /app/backend

RUN apk add --update --no-cache autoconf bash libtool automake python3 py3-pip alpine-sdk openssh-keygen yarn

# Install packages first so that Docker doesn't run `yarn install` if the packages haven't changed.
# The APDM/ADSP SemApps compatibility patchers and the oidc-provider Solid-OIDC patcher (every script in the
# postinstall chain, and the local helpers they require) must be present before dependency installation so
# production images patch the exact pinned artifacts and fail closed if their reviewed contracts drift.
# tests/docker-postinstall-patchers.test.js checks this list against package.json.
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
ADD backend/scripts/patch-semapps-activitypub-inbound-combined-write.js /app/backend/scripts/patch-semapps-activitypub-inbound-combined-write.js
ADD backend/scripts/patch-oidc-provider-solid-token.js /app/backend/scripts/patch-oidc-provider-solid-token.js
RUN yarn install && yarn cache clean

FROM node:22-alpine

# Take the base image's security fixes published since it was built.
RUN apk upgrade --no-cache

WORKDIR /app/backend

RUN npm install --global pm2 && npm cache clean --force

COPY --from=build /app/backend/node_modules /app/backend/node_modules
ADD backend /app/backend
ADD docker/ecosystem.config.js /app/backend

EXPOSE 3000

CMD [ "pm2-runtime", "ecosystem.config.js" ]
