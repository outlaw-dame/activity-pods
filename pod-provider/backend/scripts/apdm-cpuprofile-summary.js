#!/usr/bin/env node
'use strict';

/**
 * Summarizes a V8 .cpuprofile (from node --cpu-prof) by self time.
 * Prints the top packages and the top functions. File paths are reduced to
 * package-relative names; no profile content other than code locations is printed.
 *
 * Usage: node scripts/apdm-cpuprofile-summary.js <file.cpuprofile> [topN]
 */

const fs = require('fs');

function packageOf(url) {
  if (!url) return '(native/idle)';
  if (url.startsWith('node:')) return 'node:internal';
  const marker = '/node_modules/';
  const index = url.lastIndexOf(marker);
  if (index >= 0) {
    const rest = url.slice(index + marker.length).split('/');
    return rest[0].startsWith('@') ? `${rest[0]}/${rest[1]}` : rest[0];
  }
  const app = url.indexOf('/app/backend/');
  if (app >= 0) return `app:${url.slice(app + '/app/backend/'.length).split('/').slice(0, 2).join('/')}`;
  return 'other';
}

function location(url, line) {
  const marker = '/node_modules/';
  const index = url ? url.lastIndexOf(marker) : -1;
  const short = index >= 0 ? url.slice(index + marker.length) : (url || '').replace(/^.*\/app\/backend\//u, 'app/');
  return `${short}:${line + 1}`;
}

function summarize(profile, topN = 40) {
  const nodes = new Map(profile.nodes.map(node => [node.id, node]));
  const selfMicros = new Map();
  const { samples, timeDeltas } = profile;
  for (let index = 0; index < samples.length; index += 1) {
    const delta = timeDeltas[index + 1] !== undefined ? timeDeltas[index + 1] : 0;
    selfMicros.set(samples[index], (selfMicros.get(samples[index]) || 0) + Math.max(0, delta));
  }
  const total = [...selfMicros.values()].reduce((sum, value) => sum + value, 0);
  const byPackage = new Map();
  const byFunction = new Map();
  for (const [id, micros] of selfMicros) {
    const node = nodes.get(id);
    if (!node) continue;
    const { functionName, url, lineNumber } = node.callFrame;
    const name = functionName || '(anonymous)';
    if (name === '(idle)' || name === '(program)' || name === '(garbage collector)') {
      byPackage.set(name, (byPackage.get(name) || 0) + micros);
      continue;
    }
    const pkg = packageOf(url);
    byPackage.set(pkg, (byPackage.get(pkg) || 0) + micros);
    const key = `${name} ${location(url, lineNumber)}`;
    byFunction.set(key, (byFunction.get(key) || 0) + micros);
  }
  const rank = map =>
    [...map.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, topN)
      .map(([key, micros]) => ({ key, ms: Math.round(micros / 1000), pct: Number(((micros / total) * 100).toFixed(2)) }));
  return { totalMs: Math.round(total / 1000), packages: rank(byPackage), functions: rank(byFunction) };
}

if (require.main === module) {
  const [file, topArg] = process.argv.slice(2);
  const result = summarize(JSON.parse(fs.readFileSync(file, 'utf8')), Number(topArg) || 40);
  console.log(`total sampled ${result.totalMs} ms`);
  console.log('--- self time by package ---');
  for (const item of result.packages) console.log(`${String(item.pct).padStart(6)}%  ${String(item.ms).padStart(7)} ms  ${item.key}`);
  console.log('--- self time by function ---');
  for (const item of result.functions) console.log(`${String(item.pct).padStart(6)}%  ${String(item.ms).padStart(7)} ms  ${item.key}`);
}

module.exports = { summarize, packageOf };
