// node --test scripts/deploy/shadow-report.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { summarize, markdown } from './shadow-report.mjs';

const line = (url, d, s, r) => ({ message: `[RemoteFetch] shadow difference for ${url}: direct ${d} / sidecar ${s} (${r})` });

test('groups by domain and outcome and drops the fetched paths', () => {
  const summary = summarize([
    line('https://mastodon.social/users/alice', 200, 403, 'domain-blocked'),
    line('https://mastodon.social/users/bob/outbox', 200, 403, 'domain-blocked'),
    line('https://gts.example/users/carol', 200, 502, 'remote-fetch-unavailable'),
    { message: 'unrelated line' },
    { message: '[RemoteFetch] shadow something else' }
  ]);
  assert.equal(summary.total, 3);
  assert.equal(summary.unparsed, 1);
  assert.deepEqual(summary.rows[0], { domain: 'mastodon.social', direct: '200', sidecar: '403', reason: 'domain-blocked', count: 2 });
  const text = markdown(summary);
  assert.ok(!text.includes('alice') && !text.includes('/users/'), 'paths must never reach the public summary');
  assert.match(text, /\| mastodon\.social \| 200 \| 403 \| domain-blocked \| 2 \|/);
});

test('says plainly when there were no differences', () => {
  assert.match(markdown(summarize([])), /No differences/);
});
