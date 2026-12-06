# Isolated Java 17 compatibility rehearsal. No production image replacement.
ARG FUSEKI_IMAGE
ARG JAVA_IMAGE
FROM ${FUSEKI_IMAGE} AS semapps
FROM ${JAVA_IMAGE}
ARG FUSEKI_IMAGE
ARG JAVA_IMAGE
# Accept only exact digest references to reviewed upstream image families.
RUN printf '%s\n' "$FUSEKI_IMAGE" | grep -Eq '^(docker.io/)?semapps/jena-fuseki-webacl@sha256:[a-f0-9]{64}$' && \
    printf '%s\n' "$JAVA_IMAGE" | grep -Eq '^(docker.io/)?(library/)?eclipse-temurin@sha256:[a-f0-9]{64}$' && \
    java -version && command -v wget
# Copy the existing Jena/WebACL application distribution, not the old JRE
# or its ambient entrypoint/configuration. Retain the tested TLS launcher.
COPY --from=semapps /jena-fuseki /jena-fuseki
COPY docker/fuseki/hosted-rehearsal-entrypoint.sh /opt/paper/hosted-rehearsal-entrypoint.sh
RUN test -x /jena-fuseki/fuseki-server && test -d /jena-fuseki/extra && \
    mkdir -p /fuseki && chmod 0555 /opt/paper/hosted-rehearsal-entrypoint.sh
ENV FUSEKI_HOME=/jena-fuseki FUSEKI_BASE=/fuseki
ENTRYPOINT ["/bin/sh","/opt/paper/hosted-rehearsal-entrypoint.sh"]
CMD []
