# TypeScript in the backend

The backend is moving from JavaScript to TypeScript one module at a time. Converted
and unconverted code run side by side, and nothing is compiled: Node 22.18 and later
run TypeScript files directly by removing their type annotations, so the code that
runs in production is the code in the repository.

## How a converted module looks

- **File name:** `name.mts`. The `.mts` extension tells both Node and the TypeScript
  compiler that the file is an ES module, so they agree on how it loads.
- **Imports and exports:** ES module syntax (`import`, `export`). Name the file you
  import with its extension, as Node requires: `import { x } from './other.mts'`.
  JavaScript that has not been converted yet is imported the same way
  (`import legacy from './legacy.js'`).
- **Named exports only.** Unconverted CommonJS code loads a converted module with
  `require('./name.mts')` and gets its named exports. A default export would arrive
  as `.default` instead, so do not use one. Moleculer services are one exception
  (see below). The other is a module that plain-Node scripts import whole
  (`import mode from '../../utils/paper-release-mode.mts'`, as the candidate proofs and the
  hosted images do): it also exports, as its default, one object holding the same functions,
  as `module.exports` did. CommonJS code that uses such a module as one object, or stands it in
  for a test, takes `require('./name.mts').default`, so a test that replaces one of its
  functions (`t.mock.method(mode, ...)`) still reaches every caller of that object.
- **Only erasable syntax.** Node removes types; it does not compile. Enums,
  namespaces with values, parameter properties and `import x = require()` are
  refused by the compiler (`erasableSyntaxOnly`). Use union types and plain objects.
- **No `__dirname`, `__filename` or `require`** in an ES module. Use
  `import.meta.dirname`, `import.meta.filename`, or `createRequire(import.meta.url)`.
- **Default exports of ES module packages:** Jest's transformer turns both the package
  and the `.mts` file into CommonJS, and there a default import
  (`import dataModel from '@rdfjs/data-model'`) gets the whole module instead of its
  default export. Read such a package with `createRequire` and take `.default`, as
  `services/sai/registry-set.mts` does. Named imports (`@semapps/*`) and default
  imports of CommonJS packages (`moleculer`, `url-join`) are not affected.
- **Callers:** change each `require('./name')` to `require('./name.mts')`; Node does
  not add the extension for TypeScript files.
- **Syntax checks:** `node --check name.mts` exits 0 without parsing the file, so it
  proves nothing. To check that a converted module loads, require it:
  `node -e "require('./name.mts')"`.
- **No hot reload:** a module loaded with `require(esm)` stays in memory even when its
  `require.cache` entry is deleted, so Moleculer's `--hot` reload (`yarn dev`) and
  scripts that re-require a module to reset it keep the old code until the process
  restarts. That includes a converted service: `--hot` notices the change and
  recreates the service, but from the schema it loaded first. Jest is not affected;
  it has its own module registry.

`utils/wasm-memory-cap.mts`, its caller `services/utils/app-sparql-sandbox-worker.mts`
and its test `tests/wasm-memory-cap.test.mts` are the first converted module and the
reference for the pattern.

## Moleculer services

The service loader (`resolveServicePatterns` in `config/moleculer-fabric.js`) loads
`services/*.{js,mts}` and `services/!(utils)/**/*.{js,mts}`, so a service converted
to `name.mts` (or `name.service.mts`) in place keeps loading, in the same order.
Helpers under `services/utils/` are never loaded as services, whatever their
extension, and nothing else under `services/` may be a `.js` or `.mts` file that is
not a service.

Moleculer's `ServiceBroker.loadService` reads a module's `default` export when it has
one, so a converted service exports its schema twice: as a named export, which
CommonJS callers and tests destructure (`const { FilesService } =
require('../services/files.mts')`), and as the default export, which the loader uses.
Both are the same object:

```ts
export const FilesService = {
  name: 'files'
  // mixins, settings, ...
};

// Moleculer's service loader reads the default export.
export default FilesService;
```

Keep the name the schema had, or give it a clear PascalCase name ending in `Service`.
A service that is a SemApps service unchanged re-exports it under its own name
(`export { PreferencesFileService }; export default PreferencesFileService;`).
Mixins that services use follow the named-exports-only rule.

Actions, methods, events, hooks and lifecycle handlers keep method syntax, because
Moleculer binds `this` to the service. Type `this` with a `this:` parameter naming the
parts of the service the handler uses (it is erased like any other annotation).
`services/blocked-collection-sharing-api.service.mts` and
`services/solid/storage.mts` show the pattern.

Static imports run before the module's own code, so a service that reads `config/config.js`
with `createRequire` now loads it after everything it imports. `config/config.js` reads the
`.env` files; a project module that reads an environment variable when it loads (such as
`utils/log-privacy.mts`) and was loaded after the configuration before the conversion is
required after it instead, with its type taken from a type-only import:
`const { hashForLog } = require('../../utils/log-privacy.mts') as typeof import('../../utils/log-privacy.mts');`
(`services/core/username-review-worker.service.mts`, `services/core/activitypub.mts`).

A converted service must not be part of an import cycle with CommonJS project code:
Node refuses to `require()` an ES module that is still loading
(`ERR_REQUIRE_CYCLE_MODULE`). A service that imports, directly or through other
modules, CommonJS code that requires it back stays JavaScript until the cycle is gone.

## No new JavaScript

A pull request may not add a `.js`, `.cjs`, `.mjs` or `.jsx` file, or rename a TypeScript file to
JavaScript, outside the allow list in `.github/javascript-allowlist.txt` (configuration files that
their tools read only as JavaScript, the upstream `app-framework/`, build output). The **No new
JavaScript** workflow runs `scripts/check-no-new-javascript.mts`; to run it locally against
master: `node pod-provider/backend/scripts/check-no-new-javascript.mts --base origin/master`.
JavaScript files that already exist are not affected.

## Checking types

```
cd pod-provider/backend
yarn typecheck
```

This runs the TypeScript compiler over every `.ts`, `.mts` and `.cts` file with the
settings in `tsconfig.json` (strict, with unchecked index access treated as possibly
`undefined`). JavaScript files are not checked; a TypeScript file that imports one
sees its types where TypeScript can infer them. The compiler and type packages are
pinned in `scripts/typecheck.sh` and installed once into a cache directory, so they
are not backend dependencies. CI runs the same script in the Backend checks workflow.

Declarations for globals that TypeScript only describes in its browser library (such
as `WebAssembly`) live in `types/`.

## Tests

Tests can be written in TypeScript as `name.test.mts`. Jest's transformer
(`tests/support/esm-node-modules-jest-transform.js`) removes the types with esbuild,
converts the module to CommonJS and then hoists `jest.mock()` calls with babel-jest,
as it does for JavaScript tests. Jest's globals (`describe`, `test`, `expect`) are
typed by `@types/jest`.

## Linting

ESLint lints backend TypeScript with typescript-eslint's recommended and stylistic
rules, without type information; the compiler is the type check.

## Order of conversion

1. Leaf utilities under `utils/` and `services/utils/` that other code only calls.
2. Shared helpers and mixins, once the utilities they use are converted.
3. Moleculer services. The service loader (`config/moleculer-fabric.js`) loads `.mts`
   services alongside `.js` ones. Each converted service exports its schema as a
   named export and also as its default export, which Moleculer's loader reads (see
   [Moleculer services](#moleculer-services)). Start with small services that few
   modules require and that tests cover; the large and central ones (`services/core/`,
   `services/api.mts`, ActivityPub delivery, OAuth) come later.

Each step keeps the full backend test suite and the type check green.

## Node version

Running `.mts` files needs Node 22.18 or later (`engines` in `package.json`). The
production image uses `node:22-alpine`, and the CI workflows that pin a Node version
pin 22.18.0.
