'use strict';

// parse5 8 and its tree adapters are ES-module-only. Production Node 22.12+ loads them from cheerio's CommonJS
// build natively; Jest needs them converted (see transformIgnorePatterns in the root jest.config.js). This keeps
// any test that loads a service using juice (email-templates) or cas (@semapps/auth's CAS strategy) loadable.
const { createRequire } = require('node:module');

test('cheerio 1.0.0 via juice loads parse5 8 under Jest', () => {
  const juice = require('juice');
  expect(juice('<style>p{margin:0}</style><p>hi</p>')).toMatch(/<p style="margin: 0;">hi<\/p>/);
  const cheerio = createRequire(require.resolve('juice'))('cheerio');
  const $ = cheerio.load('<ul><li>a</li><li>b</li></ul>');
  expect($('li:nth-child(2)').text()).toBe('b');
});

test('cheerio 1.2.0 via cas loads parse5 8 under Jest', () => {
  const casRequire = createRequire(createRequire(require.resolve('passport-cas2')).resolve('cas'));
  const cheerio = casRequire('cheerio');
  expect(cheerio.load('<p>x<p>y')('p').length).toBe(2);
  expect(cheerio.load('<cas:user>synthetic</cas:user>', { xml: true })('cas\\:user').text()).toBe('synthetic');
});
