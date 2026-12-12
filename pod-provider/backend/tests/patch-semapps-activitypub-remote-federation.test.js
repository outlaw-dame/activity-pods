'use strict';

const fs = require('fs');
const path = require('path');
const patch = require('../scripts/patch-semapps-activitypub-remote-federation');
const { assertModuleSyntax } = require('../scripts/lib/semapps-dist-patch');
const { pristine, patchedChain } = require('./support/apdm-semapps-1.3.6');

const backend = path.resolve(__dirname, '..');

describe('SemApps remote federation patch', () => {
  test('patches the pristine actor, the chained outbox and the signature service into valid modules', () => {
    const chain = patchedChain({ until: 'inbound' });
    for (const [patcher, source] of [
      [patch.patchActor, pristine('actor')],
      [patch.patchOutbox, chain.outbox],
      [patch.patchSignature, pristine('httpSignatures')]
    ]) {
      const result = patcher(source);
      expect(result.changed).toBe(true);
      expect(result.source).toContain(patch.MARKER);
      expect(() => assertModuleSyntax(result.source)).not.toThrow();
      // Running it again verifies instead of patching twice.
      expect(patcher(result.source)).toEqual({ source: result.source, changed: false });
    }
  });

  test('fetches remote actors as ActivityPub documents, signed only for a local webId on another origin', () => {
    const { source } = patch.patchActor(pristine('actor'));
    expect(source).not.toContain("headers: { Accept: 'application/json' }");
    expect(source).toContain(JSON.stringify(patch.ACCEPT));
    expect(source).toContain("new URL(webId).origin !== new URL(actorUri).origin");
    expect(source).toContain("!(await ctx.call('ldp.remote.isRemote', { resourceUri: webId }))");
    expect(source).toContain("ctx.call('signature.generateSignatureHeaders', { url: actorUri, method: 'GET', actorUri: signer })");
    // A page that isn't JSON (an HTML profile) reads as no actor rather than throwing.
    expect(source).toMatch(/try \{\s+return await response\.json\(\);\s+\}\s+catch \{\s+return false;/u);
  });

  test('native remote delivery resolves the inbox as the sender and posts activity+json', () => {
    const { source } = patch.patchOutbox(patchedChain({ until: 'inbound' }).outbox);
    const remotePost = source.slice(source.indexOf('remotePost: {'));
    expect(remotePost).toContain("webId: typeof activity.actor === 'string' ? activity.actor : 'system'");
    expect(remotePost).toContain("'Content-Type': 'application/activity+json'");
    expect(remotePost).not.toContain("'Content-Type': 'application/json',");
    // Local delivery still resolves inboxes as 'system'.
    expect(source.slice(0, source.indexOf('remotePost: {'))).toContain("predicate: 'inbox',\n                webId: 'system'");
  });

  test('signs with <actor>#main-key, the key id Pods present', async () => {
    const { source } = patch.patchSignature(pristine('httpSignatures'));
    const start = source.indexOf('keyId: (() => {') + 'keyId: '.length;
    const end = source.indexOf('})(),', start) + '})()'.length;
    // eslint-disable-next-line no-new-func
    const keyIdFor = new Function('actorUri', `return ${source.slice(start, end)};`);
    expect(keyIdFor('https://pods.example/alice')).toBe('https://pods.example/alice#main-key');
    expect(keyIdFor('https://pods.example/alice#me')).toBe('https://pods.example/alice#me');
    expect(keyIdFor('https://user:pw@pods.example/alice')).toBe('https://user:pw@pods.example/alice');
    expect(keyIdFor('not a url')).toBe('not a url');
  });

  test('refuses a drifted SemApps source and a marker without the full patch', () => {
    expect(() => patch.patchActor('export default {};')).toThrow(/expected exactly 1 occurrence/u);
    expect(() => patch.patchSignature(`// ${patch.MARKER}\n`)).toThrow(/without the complete patch/u);
  });

  test('runs in the postinstall chain after the other SemApps patches and ships in the image', () => {
    const { scripts } = JSON.parse(fs.readFileSync(path.join(backend, 'package.json'), 'utf8'));
    const chain = scripts.postinstall.split('&&').map(command => command.trim());
    const own = chain.indexOf('node scripts/patch-semapps-activitypub-remote-federation.js');
    expect(own).toBeGreaterThan(chain.indexOf('node scripts/patch-semapps-activitypub-inbound-combined-write.js'));
    const dockerfile = fs.readFileSync(path.resolve(backend, '../docker/backend.dockerfile'), 'utf8');
    expect(dockerfile).toContain('backend/scripts/patch-semapps-activitypub-remote-federation.js');
  });
});
