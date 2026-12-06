# Disposable restricted native endpoint candidate, layered on the exact
# digest-locked Java 17 rehearsal image built in the same CI job.
# Not a published or deployable image contract.
FROM paper-fuseki-hosted:ci
COPY docker/fuseki/native-classes/ /opt/paper/native-classes/
RUN test -f /opt/paper/native-classes/org/apache/jena/fuseki/mgt/ActionDatasets.class && \
    test -f /opt/paper/native-classes/org/activitypods/paper/storage/NativeClaimGate.class && \
    test -f /opt/paper/native-classes/org/activitypods/paper/storage/NativePhysicalLayout.class && \
    test ! -f /opt/paper/native-classes/org/activitypods/paper/storage/NativeCreationIntentProof.class && \
    chmod -R a-w /opt/paper/native-classes
