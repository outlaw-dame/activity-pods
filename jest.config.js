'use strict';

// Applies to every `jest` run started from the repository root (CI runs them all
// from here). SemApps 1.2+ is ES-module-only; see the transformer for why Jest
// needs it converted while Node 22.12+ in production does not.

/** @type {import('jest').Config} */
module.exports = {
  testEnvironment: 'node',
  transform: {
    '\\.[cm]?[jt]sx?$': '<rootDir>/pod-provider/backend/tests/support/esm-node-modules-jest-transform.js'
  },
  // Default is to skip all of node_modules; transform the ES-module-only packages.
  transformIgnorePatterns: ['/node_modules/(?!(@semapps|@rdfjs)/)']
};
