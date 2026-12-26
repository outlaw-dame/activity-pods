'use strict';

const { AccessAuthorizationsService: service } = require('../services/sai/access-authorizations.mts');

interface RecordedCall {
  name: string;
  args: unknown;
}

function audit(operation: string, rights: string[]): Promise<RecordedCall[]> {
  const calls: RecordedCall[] = [];
  const ctx = {
    params: {
      podOwner: 'https://provider.example/users/alice#me',
      appUri: 'https://forum.example/app',
      specialRightsUris: rights
    },
    async call(name: string, args: unknown) {
      calls.push({ name, args });
      if (name === 'activitypub.collection.getContainerUri') return 'https://provider.example/collections';
      if (name === 'files.getContainerUri') return 'https://provider.example/files';
      if (name === 'activitypub.activity.getContainerUri') return 'https://provider.example/activities';
      return true;
    }
  };
  return service.actions[operation](ctx).then(() => calls);
}

describe('SAI social Group rights are not personal Pod ACL rights', () => {
  test.each(['addPermissionsFromSpecialRights', 'removePermissionsFromSpecialRights'])(
    '%s: CreateGroup and ReadGroups alone never touch WebACL or personal data',
    async operation => {
      for (const rights of [
        ['apods:CreateGroup'],
        ['apods:ReadGroups'],
        ['apods:ManageMembers'],
        ['http://activitypods.org/ns/core#ManageMembers'],
        ['apods:ReadGroups', 'apods:CreateGroup'],
        ['http://activitypods.org/ns/core#CreateGroup'],
        ['http://activitypods.org/ns/core#ReadGroups'],
        ['http://activitypods.org/ns/core#CreateGroup', 'http://activitypods.org/ns/core#ReadGroups']
      ]) {
        expect(await audit(operation, rights)).toEqual([]);
      }
    }
  );

  test('explicit legacy CreateCollection continues its existing WebACL path', async () => {
    const calls = await audit('addPermissionsFromSpecialRights', ['apods:CreateCollection']);
    expect(calls.some(c => c.name === 'webacl.resource.addRights')).toBe(true);
  });

  test('Group plus legacy Collection rights leaves legacy path explicit', async () => {
    const calls = await audit('addPermissionsFromSpecialRights', ['apods:CreateGroup', 'apods:CreateCollection']);
    expect(calls.some(c => c.name === 'webacl.resource.addRights')).toBe(true);
  });
});
