# Isolated Java 17 compatibility rehearsal. No production image replacement.
ARG FUSEKI_IMAGE=semapps/jena-fuseki-webacl@sha256:e6098e796b8594353bd157ec9017976d65538e542884d3287390197208076561
ARG JAVA_IMAGE=eclipse-temurin@sha256:2b4113ae80e31f103b284dd3bc3e008add670cf8555417b5b289fa1128f2f0a3
FROM ${FUSEKI_IMAGE} AS semapps
FROM ${JAVA_IMAGE}
ARG FUSEKI_IMAGE
ARG JAVA_IMAGE
# Accept only exact digest references to reviewed upstream image families.
RUN test "$FUSEKI_IMAGE" = 'semapps/jena-fuseki-webacl@sha256:e6098e796b8594353bd157ec9017976d65538e542884d3287390197208076561' && \
    test "$JAVA_IMAGE" = 'eclipse-temurin@sha256:2b4113ae80e31f103b284dd3bc3e008add670cf8555417b5b289fa1128f2f0a3' && \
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
