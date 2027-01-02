'use strict';

const fs = require('fs');
const path = require('path');
const { assertModuleSyntax } = require('../scripts/lib/semapps-dist-patch.ts');
const patch = require('../scripts/patch-semapps-solid-webhook-keep-channel.ts');

const pristine = () =>
  fs.readFileSync(
    path.join(path.dirname(require.resolve('@semapps/solid/package.json')), 'dist', patch.RELATIVE_PATH),
    'utf8'
  );

describe('keep a webhook channel when its receiver refuses one notification', () => {
  test('patches the pinned file into a valid module, verifies on a second run and refuses drift', () => {
    const source = pristine().includes(patch.MARKER) ? pristine().replace(patch.AFTER, patch.BEFORE) : pristine();
    const result = patch.patchWebhookChannel(source);
    expect(result.changed).toBe(true);
    expect(() => assertModuleSyntax(result.source)).not.toThrow();
    expect(patch.patchWebhookChannel(result.source)).toEqual({ source: result.source, changed: false });
    expect(() => patch.patchWebhookChannel(result.source.replace('It will be tried again.', 'x'))).toThrow(/drifted/u);
    expect(() => patch.patchWebhookChannel(source.replace(patch.BEFORE, ''))).toThrow(/refusing/u);
  });

  test('only 404 and 410 delete the channel; other refusals are retried', () => {
    const { source } = patch.patchWebhookChannel(
      pristine().includes(patch.MARKER) ? pristine().replace(patch.AFTER, patch.BEFORE) : pristine()
    );
    expect(source).toContain('response.status === 404 || response.status === 410');
    // Outside comments, the queue deletes the channel in one place only: inside the 404 / 410 branch.
    const liveLines = source.split('\n').filter((line: string) => !line.trim().startsWith('//'));
    const deleteLines = liveLines.filter((line: string) =>
      line.includes('await this.actions.delete({ resourceUri: channel.id')
    );
    expect(deleteLines).toHaveLength(1);
    const branch = source.slice(source.indexOf('response.status === 404'), source.indexOf('It has been deleted.'));
    expect(branch).toContain('await this.actions.delete({ resourceUri: channel.id');
    expect(source).toContain('It will be tried again.');
  });
});
