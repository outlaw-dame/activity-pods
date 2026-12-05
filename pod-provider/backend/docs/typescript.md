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
  as `.default` instead, so do not use one.
- **Only erasable syntax.** Node removes types; it does not compile. Enums,
  namespaces with values, parameter properties and `import x = require()` are
  refused by the compiler (`erasableSyntaxOnly`). Use union types and plain objects.
- **No `__dirname`, `__filename` or `require`** in an ES module. Use
  `import.meta.dirname`, `import.meta.filename`, or `createRequire(import.meta.url)`.
- **Callers:** change each `require('./name')` to `require('./name.mts')`; Node does
  not add the extension for TypeScript files.
- **Syntax checks:** `node --check name.mts` exits 0 without parsing the file, so it
  proves nothing. To check that a converted module loads, require it:
  `node -e "require('./name.mts')"`.
- **No hot reload:** a module loaded with `require(esm)` stays in memory even when its
  `require.cache` entry is deleted, so Moleculer's `--hot` reload and scripts that
  re-require a module to reset it keep the old code until the process restarts. Jest
  is not affected; it has its own module registry.

`utils/wasm-memory-cap.mts`, its caller `services/utils/app-sparql-sandbox-worker.mts`
and its test `tests/wasm-memory-cap.test.mts` are the first converted module and the
reference for the pattern.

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
3. Moleculer services. The service loader (`config/moleculer-fabric.js`) loads
   `services/*.js`; it needs `.mts` patterns, and each service must export its schema
   as a named export the loader picks up. That change comes with the first converted
   service.

Each step keeps the full backend test suite and the type check green.

## Node version

Running `.mts` files needs Node 22.18 or later (`engines` in `package.json`). The
production image uses `node:22-alpine`, and the CI workflows that pin a Node version
pin 22.18.0.
