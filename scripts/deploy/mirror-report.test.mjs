import { test } from 'node:test';
import assert from 'node:assert/strict';
import { summarize, markdown } from './mirror-report.mjs';

const summary = (writesMirrored, timestamp) => ({
  timestamp,
  message: `triplestore mirror summary ${JSON.stringify({
    pods: 3,
    byState: { synced: 2, recopy: 1 },
    writesMirrored,
    writesFailed: 1,
    readsCompared: 10,
    readsSame: 9,
    readsDifferent: 1,
    readsOrderOnly: 0,
    readsSkipped: { busy: 2, raced: 1 },
    copies: 3,
    copiesFailed: 0
  })}`
});

test('keeps the newest summary and counts differences without names', () => {
  const result = summarize([
    summary(5, '2026-12-05T10:00:00Z'),
    summary(9, '2026-12-05T10:05:00Z'),
    { message: 'triplestore mirror difference {"kind":"rows","form":"SELECT","dataset":"alice","query":"abc"}' },
    { message: 'triplestore mirror difference {"kind":"rows","form":"SELECT","dataset":"bob","query":"def"}' },
    { message: 'triplestore mirror recopy {"dataset":"alice","reason":"x"}' },
    { message: 'triplestore mirror difference {broken' },
    { message: 'unrelated line' }
  ]);
  assert.equal(result.summary.writesMirrored, 9);
  assert.equal(result.totalDifferences, 2);
  assert.deepEqual(result.differences, { 'rows SELECT': 2 });
  assert.equal(result.recopies, 1);
  assert.equal(result.unparsed, 1);
  const text = markdown(result);
  assert.match(text, /2 read differences/);
  assert.match(text, /Writes mirrored \| 9/);
  assert.doesNotMatch(text, /alice|bob|abc|def/);
});

test('says so when the mirror is off', () => {
  assert.match(markdown(summarize([])), /No mirror summary/);
});
