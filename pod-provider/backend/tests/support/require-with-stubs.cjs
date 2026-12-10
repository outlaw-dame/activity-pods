'use strict';

/**
 * Loads a module for a dependency-free `node --test` test, with each import of
 * that module answered by a stand-in the test gives (a SemApps or Moleculer
 * package, or a project module), so the test needs no node_modules.
 *
 * It works for ES modules (.mts), whose imports a vm sandbox with a `require`
 * stand-in cannot intercept: synchronous module hooks (module.registerHooks,
 * Node 22.15+) answer the module's `import` and `createRequire` calls.
 *
 * - Only the imports of the loaded module itself are answered; what a stand-in
 *   or a Node built-in imports is untouched.
 * - Node built-ins (crypto, node:module, ...) load as usual.
 * - Any other import throws "Unexpected runtime dependency", as the vm
 *   sandboxes these tests used before did.
 * - An `import x from 'name'` gets the stand-in itself; a named import gets the
 *   stand-in's property of that name, so a stand-in object lists every name
 *   the module imports (a property whose value is undefined is enough).
 *
 * Node keeps a module loaded with require() for the whole process, so a module
 * is loaded once per test file: a second call for the same file must give the
 * same stand-ins and returns the same module.
 */
const nodeModule = require('node:module');
const path = require('node:path');
const { pathToFileURL } = require('node:url');

const STUBS = Symbol.for('activitypods.tests.requireWithStubs');
const registry = (globalThis[STUBS] = globalThis[STUBS] || new Map());
const SCHEME = 'activitypods-test-stub:';
const IDENTIFIER = /^[A-Za-z_$][\w$]*$/u;

function stubSource(key, asCommonJs) {
  const read = `globalThis[Symbol.for('activitypods.tests.requireWithStubs')].get(${JSON.stringify(key)})`;
  if (asCommonJs) return `module.exports = ${read};`;
  const [parent, specifier] = JSON.parse(key);
  const stub = registry.get(parent).stubs[specifier];
  const names =
    stub !== null && (typeof stub === 'object' || typeof stub === 'function')
      ? Object.keys(stub).filter(name => IDENTIFIER.test(name) && name !== 'default')
      : [];
  return [
    `const stub = ${read};`,
    'export default stub;',
    ...names.map(name => `export const ${name} = stub[${JSON.stringify(name)}];`)
  ].join('\n');
}

let hooksRegistered = false;
function registerHooks() {
  if (hooksRegistered) return;
  hooksRegistered = true;
  nodeModule.registerHooks({
    resolve(specifier, context, nextResolve) {
      const entry = context.parentURL && registry.get(context.parentURL);
      if (!entry || nodeModule.isBuiltin(specifier)) return nextResolve(specifier, context);
      if (!Object.hasOwn(entry.stubs, specifier)) {
        throw new Error('Unexpected runtime dependency ' + specifier + ' in ' + entry.file);
      }
      const key = JSON.stringify([context.parentURL, specifier]);
      registry.set(key, entry.stubs[specifier]);
      const asCommonJs = (context.conditions || []).includes('require');
      return { url: SCHEME + (asCommonJs ? 'cjs:' : 'esm:') + encodeURIComponent(key), shortCircuit: true };
    },
    load(url, context, nextLoad) {
      if (!url.startsWith(SCHEME)) {
        const target = registry.get(url);
        if (target && target.file) target.loadedWithStubs = true;
        return nextLoad(url, context);
      }
      const kind = url.slice(SCHEME.length, SCHEME.length + 3);
      const key = decodeURIComponent(url.slice(SCHEME.length + 4));
      const asCommonJs = kind === 'cjs';
      return { format: asCommonJs ? 'commonjs' : 'module', source: stubSource(key, asCommonJs), shortCircuit: true };
    }
  });
}

/** Loads `file` (an absolute path) with the given stand-ins for its imports, keyed by specifier. */
function requireWithStubs(file, stubs) {
  const absolute = path.resolve(file);
  const url = pathToFileURL(absolute).href;
  const entry = registry.get(url);
  if (entry && entry.stubs !== stubs) {
    throw new Error('requireWithStubs: ' + absolute + ' is already loaded with other stand-ins');
  }
  if (entry) return require(absolute);
  const created = { file: absolute, stubs, loadedWithStubs: false };
  registry.set(url, created);
  registerHooks();
  const loaded = require(absolute);
  // A module that something in this process already required without
  // stand-ins comes back from Node's cache with its real dependencies, and
  // the hooks never see it load: refuse it rather than test the wrong thing.
  if (!created.loadedWithStubs) {
    registry.delete(url);
    throw new Error('requireWithStubs: ' + absolute + ' was already loaded without stand-ins');
  }
  return loaded;
}

module.exports = { requireWithStubs };
