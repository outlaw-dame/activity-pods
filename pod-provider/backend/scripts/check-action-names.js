'use strict';

// Fails when the backend calls a Moleculer action that no service defines.
//
// Calling an action that doesn't exist throws ServiceNotFoundError, and code that catches that error and goes on
// hides the bug: activitypub.actor.isLocal (which SemApps doesn't have) silently kept every Bluesky notification from
// reaching anyone for days. This check loads every service the pod-cell launcher would start, as
// check-service-loading.js does (no store, Redis or network needed), lists the actions those services define, and
// compares them with every action name the code calls by a literal name: ctx.call('x.y'), broker.call(`${SERVICE}.y`)
// with SERVICE a string constant of the same file, and API route aliases ('POST /path': 'x.y'). Names built from other
// variables are not checked.
//
// Usage (from pod-provider/backend): node scripts/check-action-names.js
// The same two throwaway secrets as check-service-loading.js are needed.

const fs = require('node:fs');
const path = require('node:path');
const dotenvFlow = require('dotenv-flow');
const { ServiceBroker } = require('moleculer');
const { GROUP_POD_CELL, resolveServicePatterns } = require('../config/moleculer-fabric');

const glob = require(require.resolve('glob', { paths: [path.dirname(require.resolve('moleculer'))] })).sync;

const backendDir = path.resolve(__dirname, '..');
const example = dotenvFlow.parse(path.join(backendDir, '.env.example'));
for (const [key, value] of Object.entries(example)) {
  if (process.env[key] === undefined) process.env[key] = value;
}

// Calls that are known not to resolve in a broker built this way, each with why that is safe.
const ALLOWED = new Map([
  // Registered only when the optional @semapps/backup service runs; the caller checks registry.hasService first.
  ['backup.deleteDataset', 'guarded by registry.hasService'],
  // Registered by the triplestore mirror mixin only with TRIPLESTORE_MIRROR on; the caller checks that flag first.
  ['triplestore.mirror.datasetCreated', 'guarded by CONFIG.TRIPLESTORE_MIRROR'],
  // Disposable OAuth candidate services, off unless their env flags are confirmed; the policy fails closed without them.
  ['oauth-pg-epoch.current', 'disposable candidate, fails closed'],
  ['oauth-pg-epoch.verify', 'disposable candidate, fails closed'],
  ['oauth-witness-epoch.verify', 'disposable candidate, fails closed'],
  // Added by the candidates/local-native-account-store middleware in test runs only; the caller denies without it.
  ['auth.account.providerOwnerReady', 'test-only middleware, fails closed']
]);

// Where calls are looked for. Tests, proof scripts and candidates call their own stand-in services.
const SOURCE_DIRS = ['services', 'lib', 'middlewares', 'mixins', 'utils', 'config'];
const SKIP_DIRS = new Set(['node_modules', 'tests', 'dist']);
// A literal action name: a service name, a dot, an action. Upper-case names (Redis commands) and bare method names
// (helpers named call) have no dot or don't start lower-case, so they are not action names.
const ACTION_NAME = /^[a-z][a-z0-9-]*(?:\.[a-z0-9-]+)*\.[A-Za-z_$][A-Za-z0-9_$]*$/u;
const CALL = /\.(?:call|mcall)\s*(?:<[^>()]*>)?\(\s*(['"`])((?:(?!\1)[^\\\n])*)\1/gu;
const ALIAS = /['"](?:GET|POST|PUT|PATCH|DELETE|HEAD) [^'"]*['"]\s*:\s*['"]([a-z][^'"]*)['"]/gu;
const CONSTANT = /(?:^|\n)\s*(?:export\s+)?const\s+([A-Z][A-Z0-9_]*)\s*=\s*['"]([^'"]+)['"]/gu;

function loadActions() {
  const files = [];
  for (const pattern of resolveServicePatterns(GROUP_POD_CELL)) {
    for (const file of glob(pattern, { cwd: backendDir, absolute: true })) {
      if (!files.includes(file)) files.push(file);
    }
  }
  // A cacher, so the services SemApps creates only with one (ldp.cache, webacl.cache) are defined too.
  const broker = new ServiceBroker({ logger: false, cacher: 'Memory' });
  const failures = [];
  for (const file of files) {
    try {
      broker.loadService(file);
    } catch (error) {
      failures.push(`${path.relative(backendDir, file)}: ${error && error.message}`);
    }
  }
  const actions = new Set();
  for (const service of broker.services) {
    for (const name of Object.keys(service.schema.actions || {})) actions.add(`${service.fullName}.${name}`);
  }
  return { actions, failures, services: broker.services.length };
}

function sourceFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (SKIP_DIRS.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) sourceFiles(full, out);
    else if (/\.(?:mts|ts|js|cjs|mjs)$/u.test(entry.name) && !entry.name.endsWith('.d.ts')) out.push(full);
  }
  return out;
}

function calledNames() {
  const found = [];
  for (const dir of SOURCE_DIRS) {
    const root = path.join(backendDir, dir);
    if (!fs.existsSync(root)) continue;
    for (const file of sourceFiles(root)) {
      const source = fs.readFileSync(file, 'utf8');
      const constants = new Map();
      for (const match of source.matchAll(CONSTANT)) constants.set(match[1], match[2]);
      const where = index => `${path.relative(backendDir, file)}:${source.slice(0, index).split('\n').length}`;
      for (const match of source.matchAll(CALL)) {
        let name = match[2];
        if (match[1] === '`') {
          // Only `${CONSTANT}.action` names can be resolved; any other ${...} is left out.
          name = name.replace(/\$\{([A-Z][A-Z0-9_]*)\}/gu, (all, key) => constants.get(key) ?? all);
          if (name.includes('${')) continue;
        }
        if (ACTION_NAME.test(name)) found.push({ name, where: where(match.index) });
      }
      for (const match of source.matchAll(ALIAS)) {
        if (ACTION_NAME.test(match[1])) found.push({ name: match[1], where: where(match.index) });
      }
    }
  }
  return found;
}

const { actions, failures, services } = loadActions();
const missing = [];
let checked = 0;
for (const { name, where } of calledNames()) {
  checked += 1;
  if (!actions.has(name) && !ALLOWED.has(name)) missing.push(`${name} (${where})`);
}
fs.writeSync(
  1,
  `${JSON.stringify({ services, actions: actions.size, calls: checked, missing, loadFailures: failures }, null, 1)}\n`
);
process.exit(services === 0 || failures.length > 0 || missing.length > 0 ? 1 : 0);
