# Candidate hosted maintenance image. Use only after independent recovery qualification.
FROM semapps/jena-fuseki-webacl@sha256:e6098e796b8594353bd157ec9017976d65538e542884d3287390197208076561
COPY docker/fuseki/compact-on-start.sh docker/fuseki/compact-databases.js docker/fuseki/entrypoint-with-compaction.sh /opt/papel/fuseki-maintenance/
RUN chmod 0555 /opt/papel/fuseki-maintenance/*.sh && chmod 0444 /opt/papel/fuseki-maintenance/compact-databases.js
# No new copies on ordinary starts. Preserve existing interrupted-ledger recovery.
ENV FUSEKI_COMPACT_ON_START=false
ENTRYPOINT ["/bin/bash","/opt/papel/fuseki-maintenance/entrypoint-with-compaction.sh"]
CMD ["/jena-fuseki/fuseki-server"]
