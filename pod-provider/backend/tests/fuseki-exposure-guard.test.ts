/**
 * Guards for Fuseki's network exposure and admin credential.
 *
 * Pod datasets get no access control inside Fuseki, so the admin credential
 * and the port are the whole perimeter: anyone who reaches Fuseki with the
 * password reads every Pod. See pod-provider/docs/pod-sparql-access-control.md.
 */
const fs: typeof import('fs') = require('fs');
const os: typeof import('os') = require('os');
const path: typeof import('path') = require('path');
const { spawnSync }: typeof import('child_process') = require('child_process');

const POD_PROVIDER = path.resolve(__dirname, '../..');
const ENTRYPOINT = path.join(POD_PROVIDER, 'docker/fuseki/hardened-entrypoint.sh');
const composeFiles = fs
  .readdirSync(POD_PROVIDER)
  .filter(name => /^docker-compose.*\.ya?ml$/.test(name))
  .map(name => ({ name, text: fs.readFileSync(path.join(POD_PROVIDER, name), 'utf8') }));

// Only the reverse proxy is meant to listen on public interfaces.
const PUBLIC_PORTS: Record<string, string[] | undefined> = { 'docker-compose.yml': ['80:80', '443:443'] };

describe('compose port exposure', () => {
  test.each(composeFiles.map((f): [string, string] => [f.name, f.text]))(
    '%s publishes services on loopback only',
    (name, text) => {
      const published = [...text.matchAll(/^\s+-\s+['"]?([0-9.:]+)['"]?\s*$/gm)]
        .map(m => m[1]!)
        .filter(v => v.includes(':'));
      const exposed = published.filter(mapping => !mapping.startsWith('127.0.0.1:'));
      expect(exposed).toEqual(PUBLIC_PORTS[name] || []);
    }
  );

  test('legacy Fuseki is opt-in and keeps the hardened entrypoint and a required password', () => {
    const { text } = composeFiles.find(f => f.name === 'docker-compose.yml')!;
    const fuseki = text.slice(text.indexOf('\n  fuseki:'), text.indexOf('\n  oxigraph:'));
    expect(fuseki).toContain("profiles: ['fuseki']");
    expect(fuseki).toContain("entrypoint: ['/bin/sh', '/opt/apods/hardened-entrypoint.sh']");
    // fuseki-server, optionally with Jetty settings (fuseki-runtime-contract.test.js pins those).
    expect(fuseki).toContain("command: ['/jena-fuseki/fuseki-server'");
    expect(fuseki).toContain('./docker/fuseki/hardened-entrypoint.sh:/opt/apods/hardened-entrypoint.sh:ro');
    expect(fuseki).toMatch(/ADMIN_PASSWORD: \$\{SEMAPPS_TRIPLESTORE_PASSWORD:-\$\{SEMAPPS_JENA_PASSWORD:\?/);
    expect(fuseki).toContain("'127.0.0.1:3031:3030'");
  });
});

describe('Oxigraph service', () => {
  const { text } = composeFiles.find(f => f.name === 'docker-compose.yml')!;
  const start = text.indexOf('\n  oxigraph:');
  const oxigraph = text.slice(start, text.indexOf('\n  mailcatcher:'));

  test('is the default store, pinned by digest, on loopback, with a required password and an open-file limit', () => {
    expect(start).toBeGreaterThan(0);
    expect(oxigraph).not.toContain('profiles:');
    expect(oxigraph).toMatch(/image: ghcr\.io\/outlaw-dame\/activitypods-oxigraph@sha256:[0-9a-f]{64}\n/);
    expect(oxigraph).toContain("'127.0.0.1:3030:3030'");
    expect(oxigraph).toMatch(/ADMIN_PASSWORD: \$\{SEMAPPS_TRIPLESTORE_PASSWORD:-\$\{SEMAPPS_JENA_PASSWORD:\?/);
    expect(oxigraph).toContain('soft: ${OXIGRAPH_NOFILE:-1048576}');
    expect(oxigraph).toContain('mem_limit:');
  });
});

describe('hardened Fuseki entrypoint', () => {
  function run(password: string | undefined) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fuseki-entry-'));
    const home = path.join(dir, 'home');
    const base = path.join(dir, 'base');
    fs.mkdirSync(path.join(home, 'extra'), { recursive: true });
    fs.mkdirSync(base);
    const stub = path.join(dir, 'image-entrypoint.sh');
    // Stands in for the image's /docker-entrypoint.sh and reports what it was handed.
    fs.writeFileSync(stub, '#!/bin/sh\necho "args=$* password=${ADMIN_PASSWORD:-unset}"\n', { mode: 0o755 });
    const env: NodeJS.ProcessEnv = {
      PATH: process.env.PATH,
      FUSEKI_HOME: home,
      FUSEKI_BASE: base,
      FUSEKI_IMAGE_ENTRYPOINT: stub
    };
    if (password !== undefined) env.ADMIN_PASSWORD = password;
    const result = spawnSync('sh', [ENTRYPOINT, '/jena-fuseki/fuseki-server'], { env, encoding: 'utf8' });
    const shiroPath = path.join(base, 'shiro.ini');
    const shiro = fs.existsSync(shiroPath) ? fs.readFileSync(shiroPath, 'utf8') : null;
    const mode = shiro ? fs.statSync(shiroPath).mode & 0o777 : null;
    fs.rmSync(dir, { recursive: true, force: true });
    return { ...result, shiro, mode };
  }

  test.each([
    ['missing', undefined],
    ['empty', ''],
    ['too short', 'admin'],
    ['containing a comma (would add a Shiro role)', 'abcdefghijklmnopqr,admin'],
    ['containing a space', 'abcdefghij klmnopqr'],
    ['containing a newline', 'abcdefghijklmnopq\n/** = anon']
  ])('refuses to start with a %s password', (_label, password) => {
    const { status, shiro, stdout } = run(password);
    expect(status).toBe(64);
    expect(shiro).toBe(null);
    expect(stdout).toBe('');
  });

  test('writes a Shiro config with no anonymous dataset listing and hands over without the password', () => {
    const password = 'Zx9/q+Lm=Tr4.Kp_w~Hs-2vB';
    const { status, shiro, mode, stdout } = run(password);
    expect(status).toBe(0);
    expect(stdout.trim()).toBe('args=/jena-fuseki/fuseki-server password=unset');
    expect(mode).toBe(0o600);
    expect(shiro).toContain(`admin=${password}\n`);
    const anon = shiro!
      .split('\n')
      .filter(line => /=\s*anon\s*$/.test(line))
      .map(line => line.split('=')[0]!.trim());
    expect(anon).toEqual(['/$/ping', '/']);
    expect(shiro).toMatch(/^\/\$\/\*\* = authcBasic,user\[admin\]$/m);
    expect(shiro).toMatch(/^\/\*\* = authcBasic,user\[admin\]$/m);
  });
});
