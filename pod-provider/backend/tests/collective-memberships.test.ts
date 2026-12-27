'use strict';
const crypto = require('node:crypto');
const { CollectiveMembershipsService: service } = require('../services/collective-memberships.service.mts');
const rdf = require('../utils/collective-membership-rdf.mts');
const gate = require('../services/utils/collective-release-gate.mts');

const groupId = 'cg_1234567890abcdef1234567890abcdef';
const owner = 'https://paper.example/users/alice#me';
const app = 'https://paper.example/app';
const member = 'https://remote.example/users/bob';
const secret = 'membership-test-secret-' + 'f'.repeat(40);
const settings = { enabled: true, approvedApps: [app], secret };

/** A call the action made; args are the Moleculer call parameters it sent. */
interface RecordedCall {
  name: string;
  args: any;
}
/** What a fake answers: fixed rows, or rows computed from the calls made so far. */
type Answer = unknown[] | ((calls: RecordedCall[]) => unknown[]);

function authorized(operation: string, extras: Record<string, unknown> = {}) {
  const params = {
    groupId,
    owner,
    app,
    ...extras
  };
  const requestHash = service._test.canonicalRequest(operation, params);
  const issuedAt = Date.now() - 500;
  const expiresAt = issuedAt + 30000;
  const fields = [service._test.PURPOSE, operation, groupId, owner, app, requestHash, issuedAt, expiresAt];
  const mac = crypto.createHmac('sha256', secret).update(JSON.stringify(fields)).digest('hex');
  return {
    ...params,
    grant: {
      purpose: service._test.PURPOSE,
      operation,
      groupId,
      owner,
      app,
      requestHash,
      issuedAt,
      expiresAt,
      mac
    }
  };
}
const isConsentRead = (args: { query: string }) => args.query.includes('SELECT ?consentRevision');
function fakeCtx(
  params: Record<string, unknown>,
  queryRows: Answer,
  rightsProvider: (calls: RecordedCall[]) => unknown = () => ['http://activitypods.org/ns/core#ManageMembers'],
  consentRows: Answer = [{ consentRevision: { value: '7' } }]
) {
  const calls: RecordedCall[] = [];
  const ctx = {
    params,
    async call(name: string, args: any) {
      calls.push({ name, args });
      if (name === 'auth.account.findByWebId') return { webId: owner };
      if (name === 'app-registrations.isRegistered') return true;
      if (name === 'access-authorizations.getSpecialRights') {
        return rightsProvider(calls);
      }
      if (name === 'triplestore.query' && isConsentRead(args)) {
        return typeof consentRows === 'function' ? consentRows(calls) : consentRows;
      }
      if (name === 'triplestore.query') return typeof queryRows === 'function' ? queryRows(calls) : queryRows;
      return null;
    }
  };
  return { ctx, calls };
}
const binding = (value: unknown) => ({ value: String(value) });

describe('G2 owner-scoped membership authority release boundary', () => {
  test('no production actions can be enabled by environment flags alone', () => {
    expect(gate.CONSENT_BRIDGE_RELEASED).toBe(false);
    expect(service.settings.enabled).toBe(false);
  });
  test('disabled actions and forged grants produce zero Fuseki work', async () => {
    const params = authorized('initialize');
    const a = fakeCtx(params, [{ epoch: binding(1) }]);
    await expect(
      service.actions.initialize.handler.call({ settings: { ...settings, enabled: false } }, a.ctx)
    ).rejects.toMatchObject({ type: 'GROUP_MEMBERSHIP_DISABLED' });
    expect(a.calls).toHaveLength(0);
    const invalid = fakeCtx(
      {
        ...params,
        grant: { ...params.grant, mac: 'a'.repeat(64) }
      },
      [{ epoch: binding(1) }]
    );
    await expect(service.actions.initialize.handler.call({ settings }, invalid.ctx)).rejects.toMatchObject({
      type: 'GROUP_MEMBERSHIP_UNAUTHORIZED'
    });
    expect(invalid.calls).toHaveLength(0);
  });
  test('a valid signed grant cannot replace live SAI ManageMembers authorization', async () => {
    const params = authorized('initialize');
    const t = fakeCtx(params, [{ epoch: binding(1) }], () => ['apods:CreateGroup', 'apods:ReadGroups']);
    await expect(service.actions.initialize.handler.call({ settings }, t.ctx)).rejects.toMatchObject({
      type: 'COLLECTIVE_APP_CONSENT_MISSING'
    });
    // Only the consent-ledger revision is read before the live check; no write.
    expect(t.calls.filter(c => c.name.startsWith('triplestore.')).map(c => c.name)).toEqual(['triplestore.query']);
    expect(isConsentRead(t.calls.find(c => c.name === 'triplestore.query')!.args)).toBe(true);
  });
  test('revoked consent between membership write and final check fails closed', async () => {
    const params = authorized('change', {
      member,
      role: 'member',
      status: 'active',
      expectedEpoch: 2
    });
    let checks = 0;
    const t = fakeCtx(params, [], () => {
      checks += 1;
      return checks === 1 ? ['apods:ManageMembers'] : [];
    });
    await expect(service.actions.change.handler.call({ settings }, t.ctx)).rejects.toMatchObject({
      type: 'COLLECTIVE_APP_CONSENT_MISSING'
    });
    expect(checks).toBe(2);
    expect(t.calls.filter(c => c.name.startsWith('triplestore.'))).toHaveLength(3);
  });
  test('membership write is bound to the consent revision read before the live check', async () => {
    const params = authorized('change', {
      member,
      role: 'member',
      status: 'active',
      expectedEpoch: 2
    });
    const t = fakeCtx(params, []);
    await expect(service.actions.change.handler.call({ settings }, t.ctx)).rejects.toMatchObject({
      type: 'GROUP_MEMBERSHIP_STALE_EPOCH'
    });
    const names = t.calls.map(c => c.name);
    // Ledger revision is captured BEFORE the SAI check it is bound to.
    expect(names.slice(0, 2)).toEqual(['triplestore.query', 'auth.account.findByWebId']);
    expect(isConsentRead(t.calls[0]!.args)).toBe(true);
    const write = t.calls.find(c => c.name === 'triplestore.update')!.args.query;
    // A revocation completed after the check has advanced the revision past 7,
    // so this conditional write cannot commit under the revoked consent.
    expect(write).toContain('FILTER(xsd:integer(?membershipConsentRevision) = 7)');
  });
  test('an unreadable or pending consent ledger refuses before any write', async () => {
    for (const consentRows of [
      [],
      [{ consentRevision: binding(1) }, { consentRevision: binding(2) }],
      [{ consentRevision: binding('x') }]
    ]) {
      const params = authorized('change', {
        member,
        role: 'member',
        status: 'active',
        expectedEpoch: 2
      });
      const t = fakeCtx(params, [], undefined, consentRows);
      await expect(service.actions.change.handler.call({ settings }, t.ctx)).rejects.toMatchObject({
        type: 'GROUP_MEMBERSHIP_CONSENT_UNVERIFIED'
      });
      expect(t.calls.map(c => c.name)).toEqual(['triplestore.query']);
    }
  });
  test('membership templates require and bind an exact consent revision', () => {
    const base = {
      groupId,
      owner,
      app,
      member,
      role: 'member',
      status: 'active',
      expectedEpoch: 1,
      receipt: crypto.randomUUID()
    };
    expect(() => rdf.mutateQuery(base)).toThrow('consent revision');
    expect(() => rdf.mutateQuery({ ...base, consentRevision: 0 })).toThrow('consent revision');
    expect(() => rdf.initializeQuery({ groupId, owner, app })).toThrow('consent revision');
    expect(rdf.initializeQuery({ groupId, owner, app, consentRevision: 3 })).toContain(
      'FILTER(xsd:integer(?membershipConsentRevision) = 3)'
    );
    expect(rdf.mutateQuery({ ...base, consentRevision: 4 })).toContain(
      'FILTER(xsd:integer(?membershipConsentRevision) = 4)'
    );
  });
  test('initialization verifies real owner/account in one settings transaction', async () => {
    const t = fakeCtx(authorized('initialize'), [{ epoch: binding(1) }]);
    const result = await service.actions.initialize.handler.call({ settings }, t.ctx);
    expect(result).toEqual({ groupId, membershipRevision: 1 });
    expect(t.calls.map(c => c.name)).toEqual([
      'triplestore.query',
      'auth.account.findByWebId',
      'app-registrations.isRegistered',
      'access-authorizations.getSpecialRights',
      'triplestore.update',
      'triplestore.query',
      'auth.account.findByWebId',
      'app-registrations.isRegistered',
      'access-authorizations.getSpecialRights'
    ]);
    const storage = t.calls.filter(c => c.name.startsWith('triplestore.'));
    expect(storage.every(c => c.args.dataset === 'settings')).toBe(true);
    expect(isConsentRead(storage[0]!.args)).toBe(true);
    expect(storage[1]!.args.query).toContain('AuthAccount');
    expect(storage[1]!.args.query).toContain('deletedAt');
    expect(storage[1]!.args.query).toContain('collectiveConsentStatus "stable"');
    expect(storage[1]!.args.query).toContain('FILTER(xsd:integer(?membershipConsentRevision) = 7)');
  });
  test('membership mutation checks the same committed receipt, not just matching state', async () => {
    const params = authorized('change', {
      member,
      role: 'moderator',
      status: 'active',
      expectedEpoch: 3
    });
    let receipt = null;
    const t = fakeCtx(params, calls => {
      const body = calls.find(c => c.name === 'triplestore.update')!.args.query;
      const found = body.match(/apods:collectiveMemberMutationReceipt "([0-9a-f-]{36})"/u);
      receipt = found && found[1];
      return [
        {
          epoch: binding(4),
          role: binding('moderator'),
          status: binding('active'),
          receipt: binding(receipt),
          mutationRevision: binding(4)
        }
      ];
    });
    expect(await service.actions.change.handler.call({ settings }, t.ctx)).toMatchObject({
      membershipRevision: 4,
      member,
      role: 'moderator'
    });
    expect(receipt).toMatch(/^[0-9a-f-]{36}$/u);
    expect(t.calls.filter(c => c.name.startsWith('triplestore.'))).toHaveLength(3);
    const write = t.calls.find(c => c.name === 'triplestore.update')!.args.query;
    expect(write).toContain('FILTER(xsd:integer(?oldEpoch) = 3)');
    expect(write).toContain('apods:collectiveMemberMutationRevision ?nextEpoch');
    const losing = fakeCtx(params, [
      {
        epoch: binding(4),
        role: binding('moderator'),
        status: binding('active'),
        receipt: binding(crypto.randomUUID()),
        mutationRevision: binding(4)
      }
    ]);
    await expect(service.actions.change.handler.call({ settings }, losing.ctx)).rejects.toMatchObject({
      type: 'GROUP_MEMBERSHIP_STALE_EPOCH'
    });
  });
  test('a committed mutation is confirmed even after a concurrent write advances the epoch', async () => {
    // A commits 3 -> 4; B (any member) commits 4 -> 5 before A reads back.
    const params = authorized('change', {
      member,
      role: 'moderator',
      status: 'active',
      expectedEpoch: 3
    });
    const t = fakeCtx(params, calls => {
      const body = calls.find(c => c.name === 'triplestore.update')!.args.query;
      const receipt = body.match(/apods:collectiveMemberMutationReceipt "([0-9a-f-]{36})"/u)[1];
      return [
        {
          epoch: binding(5),
          role: binding('moderator'),
          status: binding('active'),
          receipt: binding(receipt),
          mutationRevision: binding(4)
        }
      ];
    });
    expect(await service.actions.change.handler.call({ settings }, t.ctx)).toMatchObject({
      membershipRevision: 4,
      member,
      role: 'moderator',
      status: 'active'
    });
    // Our receipt with a different committed revision is not our write.
    const wrong = fakeCtx(params, calls => {
      const body = calls.find(c => c.name === 'triplestore.update')!.args.query;
      const receipt = body.match(/apods:collectiveMemberMutationReceipt "([0-9a-f-]{36})"/u)[1];
      return [
        {
          epoch: binding(5),
          role: binding('moderator'),
          status: binding('active'),
          receipt: binding(receipt),
          mutationRevision: binding(5)
        }
      ];
    });
    await expect(service.actions.change.handler.call({ settings }, wrong.ctx)).rejects.toMatchObject({
      type: 'GROUP_MEMBERSHIP_STALE_EPOCH'
    });
  });
  test('owner identity cannot be overwritten and no provider-scanning calls occur', async () => {
    const params = authorized('change', {
      member: owner,
      role: 'admin',
      status: 'active',
      expectedEpoch: 1
    });
    const t = fakeCtx(params, []);
    await expect(service.actions.change.handler.call({ settings }, t.ctx)).rejects.toThrow('cannot modify Group owner');
    expect(t.calls).toHaveLength(0);
  });
  test('bounded keyset read returns revision-bound owner scoped page', async () => {
    const params = authorized('list', { cursor: undefined, limit: 2 });
    const t = fakeCtx(params, [
      { actor: binding(member), role: binding('member'), epoch: binding(4) },
      { actor: binding('https://paper.example/users/alice#me'), role: binding('owner'), epoch: binding(4) },
      { actor: binding('https://remote.example/users/carol'), role: binding('member'), epoch: binding(4) }
    ]);
    // This fixture intentionally returns unsorted actors; refuse it.
    await expect(service.actions.list.handler.call({ settings }, t.ctx)).rejects.toMatchObject({
      type: 'GROUP_MEMBERSHIP_SNAPSHOT_UNVERIFIED'
    });
    const queries = t.calls.filter(c => c.name === 'triplestore.query');
    expect(queries).toHaveLength(1);
    expect(queries[0]!.args.query).toContain('LIMIT 3');
    expect(queries[0]!.args.query).not.toContain('OFFSET');
  });
  test('1000-member page uses one bounded Fuseki query and fixed SAI checks', async () => {
    const rows = Array.from({ length: 1000 }, (_, i) => ({
      actor: binding('https://members.example/users/u' + String(i).padStart(5, '0')),
      role: binding('member'),
      epoch: binding(12)
    }));
    const t = fakeCtx(authorized('list', { limit: 1000 }), rows);
    const result = await service.actions.list.handler.call({ settings }, t.ctx);
    expect(result.members).toHaveLength(1000);
    expect(result.hasMore).toBe(false);
    const calls = t.calls.map(c => c.name);
    expect(calls.filter(name => name === 'triplestore.query')).toHaveLength(1);
    expect(calls.filter(name => name === 'triplestore.update')).toHaveLength(0);
    expect(calls.filter(name => name === 'auth.account.findByWebId')).toHaveLength(2);
    expect(calls.filter(name => name === 'app-registrations.isRegistered')).toHaveLength(2);
    expect(calls.filter(name => name === 'access-authorizations.getSpecialRights')).toHaveLength(2);
    expect(t.calls.find(c => c.name === 'triplestore.query')!.args.query).toContain('LIMIT 1001');
  });
  test('SAI revoke during private membership page prevents returning members', async () => {
    let reads = 0;
    const t = fakeCtx(
      authorized('list', { limit: 2 }),
      [{ actor: binding(member), role: binding('member'), epoch: binding(5) }],
      () => (++reads === 1 ? ['apods:ManageMembers'] : [])
    );
    await expect(service.actions.list.handler.call({ settings }, t.ctx)).rejects.toMatchObject({
      type: 'COLLECTIVE_APP_CONSENT_MISSING'
    });
    expect(reads).toBe(2);
    expect(t.calls.filter(c => c.name === 'triplestore.query')).toHaveLength(1);
  });
  test('membership template rejects excessive page limits and inconsistent actor URL', () => {
    expect(() => rdf.listQuery({ groupId, owner, app, limit: 1001 })).toThrow('limit');
    expect(() =>
      rdf.mutateQuery({
        groupId,
        owner,
        app,
        member: 'not an actor',
        role: 'member',
        status: 'active',
        expectedEpoch: 1,
        receipt: crypto.randomUUID()
      })
    ).toThrow('actor');
  });
});
