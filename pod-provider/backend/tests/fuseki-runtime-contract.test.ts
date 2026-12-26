const fs = require('fs');
const path = require('path');

const COMPOSE_SOURCE = fs.readFileSync(path.join(__dirname, '../../docker-compose.yml'), 'utf8');
const COMPACT_SOURCE = fs.readFileSync(path.join(__dirname, '../../docker/fuseki/compact-on-start.sh'), 'utf8');
const COMPACT_JS_SOURCE = fs.readFileSync(path.join(__dirname, '../../docker/fuseki/compact-databases.js'), 'utf8');
const WRAPPER_SOURCE = fs.readFileSync(
  path.join(__dirname, '../../docker/fuseki/entrypoint-with-compaction.sh'),
  'utf8'
);
const JETTY_SOURCE = fs.readFileSync(path.join(__dirname, '../../fuseki/jetty-small-output-buffer.xml'), 'utf8');
const BOOTSTRAP_SOURCE = fs.readFileSync(path.join(__dirname, '../../scripts/fuseki-bootstrap.sh'), 'utf8');

describe('Fuseki runtime scalability contract', () => {
  test('persistent datasets remain explicitly TDB2', () => {
    expect(BOOTSTRAP_SOURCE).toContain('--data-urlencode "dbType=tdb2"');
  });

  test('preserves the image heap default while making it operator-configurable', () => {
    expect(COMPOSE_SOURCE).toContain("JVM_ARGS: '${FUSEKI_JVM_ARGS:--Xmx1200M}'");
  });

  test('healthcheck uses low-cost Fuseki ping rather than an application query', () => {
    expect(COMPOSE_SOURCE).toContain('http://localhost:3030/$$/ping');
    expect(COMPOSE_SOURCE).not.toMatch(/healthcheck:[\s\S]*\/sparql/);
  });

  test('healthcheck stays compatible with BusyBox wget and does not expose credentials', () => {
    expect(COMPOSE_SOURCE).toContain('wget -q -O /dev/null http://localhost:3030/$$/ping || exit 1');
    // Each service's healthcheck block (its indented lines), not the rest of the file after it
    const healthchecks = [...COMPOSE_SOURCE.matchAll(/^( +)healthcheck:\n((?:\1 +.*\n)+)/gm)].map(m => m[2]);
    expect(healthchecks.length).toBeGreaterThan(0);
    for (const block of healthchecks) {
      expect(block).not.toMatch(/--user=|--password=|ADMIN_PASSWORD/);
    }
  });

  test('compacts grown TDB2 datasets before Fuseki starts, on by default with an off switch', () => {
    // The hardened entrypoint (fuseki-exposure-guard.test.js) hands over to the compaction wrapper.
    expect(COMPOSE_SOURCE).toContain('FUSEKI_IMAGE_ENTRYPOINT: /fuseki-maintenance/entrypoint-with-compaction.sh');
    expect(COMPOSE_SOURCE).toContain("command: ['/jena-fuseki/fuseki-server'");
    expect(COMPOSE_SOURCE).toContain('./docker/fuseki:/fuseki-maintenance:ro');
    expect(COMPOSE_SOURCE).toContain("FUSEKI_COMPACT_ON_START: '${FUSEKI_COMPACT_ON_START:-true}'");
  });

  test('recovery always runs, a compaction problem never stops Fuseki, and the image entrypoint still runs', () => {
    // Behaviour is covered in fuseki-compaction-recovery.test.js; this pins the wiring.
    expect(WRAPPER_SOURCE).toContain('"${COMPACT}" --recover-only');
    expect(WRAPPER_SOURCE).toContain('exec ${FUSEKI_INNER_ENTRYPOINT:-/docker-entrypoint.sh} "$@"');
  });

  test('old data is deleted only after a verified copy; interrupted copies are rolled back', () => {
    // The JS side writes START before compacting and DONE with quad counts after.
    expect(COMPACT_JS_SOURCE.indexOf("ledger('START ")).toBeLessThan(
      COMPACT_JS_SOURCE.indexOf('DatabaseMgr.compact(dsg)')
    );
    expect(COMPACT_JS_SOURCE.indexOf('DatabaseMgr.compact(dsg)')).toBeLessThan(
      COMPACT_JS_SOURCE.indexOf("ledger('DONE ")
    );
    // The shell side deletes old generations only when counts match and the new generation exists.
    expect(COMPACT_SOURCE).toContain('[ -n "${before}" ] && [ "${before}" = "${after}" ] && [ -d "${db}/${new}" ]');
    expect(COMPACT_SOURCE).toContain('removing unverified generation');
    expect(COMPACT_SOURCE).toContain('rm -rf -- "${db:?}/${g}"');
  });

  test('serves responses through a 32 KB Jetty buffer instead of a fresh 5 MB off-heap buffer per query', () => {
    expect(COMPOSE_SOURCE).toContain(
      "command: ['/jena-fuseki/fuseki-server', '--jetty-config=/fuseki-jetty/jetty-small-output-buffer.xml']"
    );
    expect(COMPOSE_SOURCE).toContain(
      './fuseki/jetty-small-output-buffer.xml:/fuseki-jetty/jetty-small-output-buffer.xml:ro'
    );
    expect(JETTY_SOURCE).toContain('<Set name="outputBufferSize">32768</Set>');
    // What fuseki-server sets itself without a Jetty file, kept.
    expect(JETTY_SOURCE).toContain('<Set name="requestHeaderSize">524288</Set>');
    expect(JETTY_SOURCE).toContain('<Property name="jetty.port" default="3030" />');
  });

  test('sets an explicit open-file limit, since every Pod dataset keeps 43 files open', () => {
    expect(COMPOSE_SOURCE).toMatch(
      /ulimits:\s+nofile:\s+soft: \$\{FUSEKI_NOFILE:-1048576\}\s+hard: \$\{FUSEKI_NOFILE:-1048576\}/
    );
  });
});
