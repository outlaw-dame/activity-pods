'use strict';

// Loads every Moleculer service the pod-cell launcher would start, in plain Node, and fails if any of them can't be
// loaded. Jest transforms TypeScript (.mts) with esbuild, so it can't catch problems that only happen when Node
// itself loads an ES module from CommonJS (an import cycle through CommonJS code, a named import from a CommonJS
// file). This check runs the real loader on the real files. It creates the services without starting the broker, so
// it needs no store, Redis or network to pass.
//
// Usage (from pod-provider/backend): node scripts/check-service-loading.ts
// Unset variables are taken from .env.example, so the result doesn't depend on the machine's environment. Two services
// refuse to load without a secret (SIDECAR_TOKEN, OAUTH_REFRESH_TOKEN_ENC_KEY_HEX), so pass throwaway values for those.
// Some services open Redis connections when they are created; with no Redis those log connection errors, which don't
// matter here, and the script exits as soon as every service is loaded.

const fs = require('node:fs');
const path = require('node:path');
const dotenvFlow = require('dotenv-flow');
const { ServiceBroker } = require('moleculer');
const { GROUP_POD_CELL, resolveServicePatterns } = require('../config/moleculer-fabric');

// The same glob Moleculer's runner uses to expand the service patterns (resolved from Moleculer's own directory, not
// whichever glob happens to be hoisted).
const glob = require(require.resolve('glob', { paths: [path.dirname(require.resolve('moleculer'))] })).sync;

const backendDir = path.resolve(__dirname, '..');
const example = dotenvFlow.parse(path.join(backendDir, '.env.example'));
for (const [key, value] of Object.entries(example)) {
  if (process.env[key] === undefined) process.env[key] = value as string;
}

const files: string[] = [];
for (const pattern of resolveServicePatterns(GROUP_POD_CELL)) {
  for (const file of glob(pattern, { cwd: backendDir, absolute: true })) {
    if (!files.includes(file)) files.push(file);
  }
}

const broker = new ServiceBroker({ logger: false });
const failures: { file: string; error: unknown }[] = [];

// A service left behind as .js next to its .mts conversion would be started twice.
const byStem = new Map<string, string>();
for (const file of files) {
  const stem = file.replace(/\.(js|mts)$/u, '');
  if (byStem.has(stem)) {
    failures.push({
      file: path.relative(backendDir, file),
      error: `duplicate of ${path.relative(backendDir, byStem.get(stem)!)}`
    });
  } else {
    byStem.set(stem, file);
  }
}
let typescript = 0;
for (const file of files) {
  try {
    broker.loadService(file);
    if (file.endsWith('.mts')) typescript += 1;
  } catch (error) {
    failures.push({
      file: path.relative(backendDir, file),
      error:
        error &&
        [(error as NodeJS.ErrnoException).code, (error as NodeJS.ErrnoException).message].filter(Boolean).join(': ')
    });
  }
}

// Write synchronously: the process exits straight after, without waiting for the services' open connections.
fs.writeSync(1, `${JSON.stringify({ files: files.length, typescript, services: broker.services.length, failures })}\n`);
process.exit(files.length === 0 || failures.length > 0 ? 1 : 0);
