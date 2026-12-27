'use strict';

// Applies to every `jest` run started from the repository root (CI runs them all
// from here). SemApps 1.2+ is ES-module-only; see the transformer for why Jest
// needs it converted while Node 22.12+ in production does not.

/** @type {import('jest').Config} */
module.exports = {
  testEnvironment: 'node',
  // Backend TypeScript is written as .mts (ES modules) and .ts; see
  // pod-provider/backend/tsconfig.json.
  moduleFileExtensions: ['js', 'mjs', 'cjs', 'jsx', 'ts', 'mts', 'cts', 'tsx', 'json', 'node'],
  // Jest's default patterns plus TypeScript ES module tests (.mts) and .cts.
  testMatch: ['**/__tests__/**/*.[jt]s?(x)', '**/?(*.)+(spec|test).[jt]s?(x)', '**/?(*.)+(spec|test).[cm]ts'],
  transform: {
    '\\.[cm]?[jt]sx?$': '<rootDir>/pod-provider/backend/tests/support/esm-node-modules-jest-transform.js'
  },
  setupFiles: ['<rootDir>/pod-provider/backend/tests/support/jest-symbol-dispose.js'],
  // Default is to skip all of node_modules; transform the ES-module-only packages (SemApps, RDF/JS, the
  // ATProto repository library with the multiformats/CBOR packages it imports, and parse5 8 with its tree
  // adapters and their nested entities/domhandler/domelementtype, which cheerio's CommonJS build require()s, and
  // domutils 4 with its dom-serializer 3, forced for GHSA-42h4-gpjh-8xhf and GHSA-67qx-9g9r-35qr, and age-encryption
  // with the @noble and @scure packages it imports, for the backups).
  // The transformer converts only files whose package is "type": "module"; CommonJS copies of the last three
  // go through babel-jest as before.
  transformIgnorePatterns: [
    '/node_modules/(?!(@semapps|@rdfjs|@atproto|multiformats|cborg|uint8arrays|parse5|parse5-htmlparser2-tree-adapter|parse5-parser-stream|entities|domhandler|domelementtype|domutils|dom-serializer|age-encryption|@noble|@scure)/)'
  ],
  // Those three packages export only an "import" condition, which Jest's CommonJS resolver does not match; point it
  // at the same files Node loads.
  moduleNameMapper: {
    '^multiformats/(.*)$': '<rootDir>/pod-provider/backend/node_modules/multiformats/dist/src/$1.js',
    '^cborg$': '<rootDir>/pod-provider/backend/node_modules/cborg/cborg.js',
    '^uint8arrays$': '<rootDir>/pod-provider/backend/node_modules/uint8arrays/dist/src/index.js'
  }
};
