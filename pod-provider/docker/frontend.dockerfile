# Two stages: the build stage has the compilers and tools that installing and
# building the app need; the image that runs only serves the static build.
FROM node:20-alpine AS build

RUN node -v
RUN npm -v

WORKDIR /app/frontend

RUN apk add --update --no-cache autoconf bash libtool automake python3 py3-pip alpine-sdk openssh-keygen yarn

# Install packages first so that Docker doesn't run `yarn install` if the packages haven't changed
# See https://making.close.com/posts/reduce-docker-image-size
ADD frontend/package.json /app/frontend
ADD frontend/yarn.lock /app/frontend
RUN yarn install && yarn cache clean

ADD frontend /app/frontend

RUN yarn run build

FROM node:22-alpine

# Take the base image's security fixes published since it was built. bash runs
# the entrypoint.
RUN apk upgrade --no-cache && apk add --no-cache bash

RUN npm install --global serve && npm cache clean --force

WORKDIR /app/frontend

COPY --from=build /app/frontend/build /app/frontend/build
ADD docker/docker-entrypoint.sh /app/frontend
RUN ["chmod", "+x", "docker-entrypoint.sh"]

EXPOSE 5001

ENTRYPOINT ["/app/frontend/docker-entrypoint.sh"]

CMD /usr/local/bin/serve -s build -l 5001
