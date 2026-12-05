# Separate nonactivated rehearsal image. Context: pod-provider.
ARG FUSEKI_IMAGE=semapps/jena-fuseki-webacl
FROM ${FUSEKI_IMAGE}
ARG FUSEKI_IMAGE
RUN printf '%s\n' "$FUSEKI_IMAGE" | grep -Eq '^(docker.io/)?semapps/jena-fuseki-webacl@sha256:[a-f0-9]{64}$'
COPY docker/fuseki/hosted-rehearsal-entrypoint.sh /opt/paper/hosted-rehearsal-entrypoint.sh
COPY fuseki/jetty-small-output-buffer.xml /opt/paper/jetty-small-output-buffer.xml
RUN chmod 0555 /opt/paper/hosted-rehearsal-entrypoint.sh && chmod 0444 /opt/paper/jetty-small-output-buffer.xml
ENTRYPOINT ["/bin/sh","/opt/paper/hosted-rehearsal-entrypoint.sh"]
CMD []
