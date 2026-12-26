'use strict';

// apods:WriteBlocks / apods:WriteMutes are capability rights checked by the moderation endpoints. On their own they
// must never open the owner's collections, files, activities or WebID through the legacy WebACL grants.
const { AccessAuthorizationsService: service } = require('../services/sai/access-authorizations.mts');

interface AuditCall {
  name: string;
  args: unknown;
}

function audit(operation: string, rights: string[]): Promise<AuditCall[]> {
  const calls: AuditCall[] = [];
  const ctx = {
    params: {
      podOwner: 'https://provider.example/users/alice#me',
      appUri: 'https://moderation.example/app',
      specialRightsUris: rights
    },
    async call(name: string, args?: unknown) {
      calls.push({ name, args });
      if (name === 'activitypub.collection.getContainerUri') return 'https://provider.example/collections';
      if (name === 'files.getContainerUri') return 'https://provider.example/files';
      if (name === 'activitypub.activity.getContainerUri') return 'https://provider.example/activities';
      return true;
    }
  };
  return service.actions[operation](ctx).then(() => calls);
}

const NS = 'http://activitypods.org/ns/core#';

describe('write:blocks and write:mutes SAI rights grant no data access', () => {
  test.each(['addPermissionsFromSpecialRights', 'removePermissionsFromSpecialRights'])(
    '%s: moderation rights alone, or with Group rights, never touch WebACL',
    async operation => {
      for (const rights of [
        ['apods:WriteBlocks'],
        ['apods:WriteMutes'],
        [`${NS}WriteBlocks`],
        [`${NS}WriteMutes`],
        ['apods:WriteBlocks', 'apods:WriteMutes'],
        ['apods:WriteBlocks', 'apods:ReadGroups']
      ]) {
        expect(await audit(operation, rights)).toEqual([]);
      }
    }
  );

  test('moderation rights beside a legacy right keep that legacy path', async () => {
    const calls = await audit('addPermissionsFromSpecialRights', ['apods:WriteBlocks', 'apods:ReadInbox']);
    expect(calls.some(c => c.name === 'webacl.resource.addRights')).toBe(true);
  });

  test('an authorization with no special rights keeps the legacy grants', async () => {
    const calls = await audit('addPermissionsFromSpecialRights', []);
    expect(calls.some(c => c.name === 'webacl.resource.addRights')).toBe(true);
  });

  test('a look-alike right is not treated as a moderation right', async () => {
    const calls = await audit('addPermissionsFromSpecialRights', ['apods:WriteBlocksAndFiles']);
    expect(calls.some(c => c.name === 'webacl.resource.addRights')).toBe(true);
  });
});
