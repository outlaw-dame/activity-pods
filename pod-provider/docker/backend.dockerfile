# Reviewed candidate base; refresh after the pending December Node security release.
FROM node:22-alpine@sha256:4e5e4d771c83a7427bf92fa7706b43a3bb0e0374ff2583319a4af2e46e05e694

RUN node -v
RUN npm -v

WORKDIR /app/backend

RUN apk add --update --no-cache autoconf bash libtool automake python3 py3-pip alpine-sdk openssh-keygen yarn nano

RUN yarn global add pm2

ADD docker/ecosystem.config.js /app/backend

# Install packages first so that Docker doesn't run `yarn install` if the packages haven't changed.
# The APDM/ADSP SemApps compatibility patchers must be present before dependency installation so production images
# patch the exact pinned SemApps artifacts and fail closed if their reviewed contracts drift.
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
RUN yarn install --frozen-lockfile --non-interactive && yarn cache clean

ADD backend /app/backend

EXPOSE 3000

CMD [ "pm2-runtime", "ecosystem.config.js" ]
