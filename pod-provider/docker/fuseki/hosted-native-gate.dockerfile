# Disposable restricted native endpoint candidate, layered on the exact
# digest-locked Java 17 rehearsal image built in the same CI job.
# Not a published or deployable image contract.
FROM paper-fuseki-hosted:ci
COPY docker/fuseki/native-classes/ /opt/paper/native-classes/
COPY docker/fuseki/hosted-native-gate-inspect.sh /opt/paper/hosted-native-gate-inspect.sh
COPY docker/fuseki/hosted-native-snapshot-verify.sh /opt/paper/hosted-native-snapshot-verify.sh
RUN chmod 0555 /opt/paper/hosted-native-gate-inspect.sh
RUN test -f /opt/paper/native-classes/org/apache/jena/fuseki/mgt/ActionDatasets.class && \
    test -f /opt/paper/native-classes/org/activitypods/paper/storage/NativeClaimGate.class && \
    test -f /opt/paper/native-classes/org/activitypods/paper/storage/NativeSaiReadFilter.class && \
    test -f /opt/paper/native-classes/org/activitypods/paper/storage/NativeSaiScopedEvaluator.class && \
    test -f /opt/paper/native-classes/org/activitypods/paper/storage/NativePhysicalLayout.class && \
    test -f /opt/paper/native-classes/org/activitypods/paper/storage/NativeSnapshotCapture.class && \
    test ! -f /opt/paper/native-classes/org/activitypods/paper/storage/NativeCreationIntentProof.class && \
    chmod -R a-w /opt/paper/native-classes
