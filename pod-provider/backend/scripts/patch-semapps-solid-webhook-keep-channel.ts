'use strict';

// SemApps deletes a webhook channel the first time its receiver answers any status >= 400, so one refused
// notification (a bad request, a busy server) silently stops every later notification for that app and user.
// Only 404 and 410 now mean the receiver no longer exists and the channel is deleted. Any other failure is
// thrown, so the queue retries the job with its own backoff and the channel stays. Still the upstream behaviour
// in @semapps/solid 1.3.6.

import type { SemappsDistPatch } from './lib/semapps-dist-patch-types.ts';

const { assertModuleSyntax, countOccurrences, locatePinnedFile, writeIfChanged } =
  require('./lib/semapps-dist-patch.ts') as SemappsDistPatch;
const fs: typeof import('fs') = require('fs');

const PACKAGE = '@semapps/solid';
const RELATIVE_PATH = 'services/notifications/channels/webhook-channel.js';
const MARKER = 'APODS_WEBHOOK_KEEP_CHANNEL_V1';
const BEFORE = `                    if (response.status >= 400) {
                        // @ts-expect-error TS(2339): Property 'actions' does not exist on type '{ name:... Remove this comment to see the full error message
                        await this.actions.delete({ resourceUri: channel.id, webId: channel.webId });
                        throw new Error(\`Webhook \${channel.sendTo} returned a \${response.status} error (\${response.statusText}). It has been deleted.\`);
                    }`;
const AFTER = `                    if (response.status === 404 || response.status === 410) { // ${MARKER}
                        // @ts-expect-error TS(2339): Property 'actions' does not exist on type '{ name:... Remove this comment to see the full error message
                        await this.actions.delete({ resourceUri: channel.id, webId: channel.webId });
                        throw new Error(\`Webhook \${channel.sendTo} returned a \${response.status} error (\${response.statusText}). It has been deleted.\`);
                    }
                    if (response.status >= 400) {
                        throw new Error(\`Webhook \${channel.sendTo} returned a \${response.status} error (\${response.statusText}). It will be tried again.\`);
                    }`;

function patchWebhookChannel(source: string) {
  if (source.includes(MARKER)) {
    if (!source.includes(AFTER) || source.includes(BEFORE) || countOccurrences(source, MARKER) !== 1) {
      throw new Error('Pinned webhook channel repair drifted');
    }
    return { source, changed: false };
  }
  if (countOccurrences(source, BEFORE) !== 1 || !source.includes('webhookPost')) {
    throw new Error('Pinned webhook channel implementation changed; refusing patch');
  }
  return { source: source.replace(BEFORE, () => AFTER), changed: true };
}

function applyPatch() {
  const { file } = locatePinnedFile(PACKAGE, RELATIVE_PATH, { label: '[Webhook channel]' });
  const original = fs.readFileSync(file, 'utf8');
  const result = patchWebhookChannel(original);
  assertModuleSyntax(result.source, '[Webhook channel]');
  writeIfChanged(file, original, result.source);
  process.stdout.write(
    `[Webhook channel] ${result.changed ? 'patched' : 'verified'} keep-channel on refused notifications\n`
  );
  return result;
}

if (require.main === module) applyPatch();
module.exports = { MARKER, BEFORE, AFTER, PACKAGE, RELATIVE_PATH, patchWebhookChannel, applyPatch };
