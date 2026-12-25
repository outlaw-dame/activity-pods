/** @type {import('jest').Config} */
const config = {
  testEnvironment: 'node',
  // tests/config.js loads backend TypeScript (.mts), see pod-provider/backend/tsconfig.json.
  moduleFileExtensions: ['js', 'mjs', 'cjs', 'jsx', 'ts', 'mts', 'cts', 'tsx', 'json', 'node'],
  transform: {
    '\\.[jt]sx?$': ['esbuild-jest'],
    // esbuild-jest doesn't take .mts/.cts; the backend's own transform strips their types and makes them CommonJS.
    '\\.[cm]ts$': '<rootDir>/../pod-provider/backend/tests/support/esm-node-modules-jest-transform.js'
  },
  transformIgnorePatterns: []
};

module.exports = config;
