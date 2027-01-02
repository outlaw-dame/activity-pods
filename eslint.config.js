const eslintJs = require('@eslint/js');
const prettier = require('eslint-plugin-prettier');
const tsEslint = require('typescript-eslint');
// const eslintJest = require('eslint-plugin-jest');
const eslintTsRules = require('./config/eslint/ts-rules');
const eslintJsRules = require('./config/eslint/js-rules');
const eslintReactRules = require('./config/eslint/react-rules');
const eslintGeneralRules = require('./config/eslint/general-rules');
const globals = require('globals');

module.exports = tsEslint.config(
  // Ignore
  {
    ignores: ['**/dist/**', '**/build/**', 'pod-provider/data/**']
  },
  // Globals
  {
    languageOptions: { globals: { ...globals.es2021, ...globals.commonjs, CONFIG: true, process: false } },
    rules: {
      'array-callback-return': 'warn',
      'arrow-body-style': 'off',
      camelcase: 'warn',
      'class-methods-use-this': 'warn',
      'consistent-return': 'warn',
      'default-case': 'off',
      'dot-notation': 'warn',
      eqeqeq: 'warn',
      'global-require': 'warn',
      'guard-for-in': 'warn',
      'import-x/extensions': 'warn',
      'import-x/newline-after-import': 'warn',
      'import-x/no-cycle': 'warn',
      'import-x/no-duplicates': 'warn',
      'import-x/no-dynamic-require': 'off',
      'import-x/no-named-default': 'warn',
      'import-x/no-unresolved': 'warn',
      'import-x/no-useless-path-segments': 'warn',
      'import-x/order': 'warn',

      'jsdoc/require-jsdoc': 'off',
      'jsdoc/require-param': 'off',
      'jsdoc/require-returns': 'off',
      'jsdoc/tag-lines': 'off',
      'no-await-in-loop': 'off',
      'no-case-declarations': 'warn',
      'no-continue': 'off',
      'no-else-return': 'off',
      'no-lonely-if': 'off',
      'no-loop-func': 'warn',
      'no-nested-ternary': 'warn',
      'no-new': 'warn',
      'no-param-reassign': 'warn',
      'no-plusplus': 'warn',
      'no-promise-executor-return': 'warn',
      'no-restricted-globals': 'warn',
      'no-restricted-syntax': 'off',
      'no-return-assign': 'warn',
      'no-return-await': 'off',
      'no-shadow': 'warn',
      'no-undef-init': 'off',
      'no-underscore-dangle': 'off',
      'no-unsafe-optional-chaining': 'warn',
      'no-unused-expressions': 'warn',
      'no-unused-vars': 'warn',
      'no-use-before-define': 'warn',
      'no-var': 'warn',

      'object-shorthand': 'off',
      'one-var': 'warn',
      'operator-assignment': 'warn',
      'prefer-arrow-callback': 'warn',
      'prefer-const': 'off',
      'prefer-destructuring': 'warn',
      'prefer-numeric-literals': 'warn',
      'prefer-promise-reject-errors': 'warn',
      'prefer-regex-literals': 'off',
      'prefer-template': 'warn',
      radix: 'off',
      'spaced-comment': 'warn',
      'vars-on-top': 'warn'
    }
  },
  // Node globals
  {
    files: [
      'app-framework/app/**',
      'pod-provider/backend/**',
      'pod-provider/docker/**',
      'pod-provider/scripts/**',
      'tests/**',
      'scripts/**',
      'pod-provider/backend/tests/**',
      'conf/*',
      'config/eslint/**',
      'eslint.config.js'
    ],
    languageOptions: { globals: { ...globals.node } }
  },
  // Rules
  eslintJs.configs.recommended,
  ...eslintReactRules,
  ...eslintGeneralRules,
  ...eslintTsRules,
  ...eslintJsRules,
  {
    files: ['pod-provider/frontend/**']
  },
  // Backend TypeScript: the compiler checks types (pod-provider/backend/scripts/typecheck.sh),
  // so these rules need no type information.
  ...[...tsEslint.configs.recommended, ...tsEslint.configs.stylistic].map(config => ({
    ...config,
    files: ['pod-provider/backend/**/*.{ts,mts,cts}']
  })),
  {
    files: ['pod-provider/backend/**/*.{ts,mts,cts}'],
    languageOptions: { parser: tsEslint.parser, sourceType: 'module' },
    rules: {
      'jsdoc/require-jsdoc': 'off',
      // Imports name the file they load, extension included, as Node requires.
      'import-x/extensions': 'off',
      // The compiler checks default and namespace imports. import-x would parse the
      // ES module build of packages such as node-fetch and markdown-it as a script.
      'import-x/default': 'off',
      'import-x/namespace': 'off'
    }
  },
  {
    // Ambient declarations describe globals the way TypeScript's own libraries do.
    files: ['pod-provider/backend/**/*.d.ts'],
    rules: { 'no-var': 'off', 'vars-on-top': 'off' }
  },
  // These SemApps runtime exports are absent from upstream TypeScript declarations.
  // Keep this exception here: CRA's separate ESLint configuration lacks import-x.
  {
    files: [
      'pod-provider/frontend/src/common/inputs/QuickCreateLocationInput/AddLocationButton.tsx',
      'pod-provider/frontend/src/resources/Location/LocationForm.tsx',
      'pod-provider/frontend/src/config/i18nProvider.ts'
    ],
    rules: { 'import-x/named': 'off' }
  },
  // Tests
  {
    files: ['docs/src/content/config.ts'],
    rules: {
      // Astro provides this exact virtual module during its build.
      'import-x/no-unresolved': ['error', { ignore: ['^astro:content$'] }]
    }
  },
  {
    files: ['tests/**', 'pod-provider/backend/tests/**', '**/*.test.js', '**/*.test.mts'],
    languageOptions: { globals: { ...globals.jest } },
    // plugins: { jest: eslintJest },
    rules: {
      // ...eslintJest.configs.recommended.rules,
      'global-require': 'off'
    }
  },
  {
    // Backend tests in TypeScript are CommonJS: they require() the code under test after jest.mock(), so the
    // mocks are in place first. Fakes often have empty methods on purpose, and fixtures for free-form JSON-LD
    // documents and Moleculer call params use `any`; the compiler still checks everything else.
    files: ['pod-provider/backend/tests/**/*.ts'],
    rules: {
      '@typescript-eslint/no-var-requires': 'off',
      '@typescript-eslint/no-require-imports': 'off',
      '@typescript-eslint/no-empty-function': 'off',
      '@typescript-eslint/no-explicit-any': 'warn'
    }
  },
  {
    // Backend scripts in TypeScript stay CommonJS, like the backend tests: they require() what they run.
    files: ['pod-provider/backend/scripts/**/*.{ts,cts}'],
    rules: {
      '@typescript-eslint/no-var-requires': 'off',
      '@typescript-eslint/no-require-imports': 'off',
      '@typescript-eslint/no-explicit-any': 'warn'
    }
  },
  // Prettier
  {
    plugins: {
      prettier
    }
  }
);
