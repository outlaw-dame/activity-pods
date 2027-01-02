const { AccessAuthorizationsService } = require('../services/sai/access-authorizations.mts');
const { AccessGrantsService } = require('../services/sai/access-grants.mts');
const { AppRegistrationsService } = require('../services/sai/app-registrations.mts');
const { DataAuthorizationsService } = require('../services/sai/data-authorizations.mts');
const { findScopedRecord } = require('../services/utils/sai-scoped-lookup.mts');

const owner = 'https://provider.example/alice';
const app = 'https://client.example/app#id';
const other = 'https://provider.example/bob';
const namespace = 'http://www.w3.org/ns/solid/interop#';

describe.each([
  ['access authorizations', AccessAuthorizationsService, 'grantedBy'],
  ['access grants', AccessGrantsService, 'grantedBy'],
  ['data authorizations', DataAuthorizationsService, 'dataOwner']
])('%s exact owner and application listing', (name, schema, ownerProperty) => {
  const storageRoot = owner + '/data';
  const container = storageRoot + '/' + name.replaceAll(' ', '-') + '/';
  const row = (id: string) => ({ id: container + id, ['interop:' + ownerProperty]: owner, 'interop:grantee': app });
  const fixture = (result: unknown, containerUri: string | null = container) => {
    const ctx = { params: { podOwner: owner, appUri: app }, call: jest.fn(async () => storageRoot) };
    const actions = {
      getContainerUri: jest.fn(async () => containerUri),
      list: jest.fn(async () => ({ 'ldp:contains': result }))
    };
    return { ctx, actions, run: () => schema.actions.getForApp.call({ actions }, ctx) };
  };
  test('retains all valid distinct rows, including singleton JSON-LD and empty lists', async () => {
    for (const [input, expected] of [
      [undefined, []],
      [[], []],
      [row('1'), [row('1')]],
      [
        [row('1'), row('2')],
        [row('1'), row('2')]
      ],
      [{ ...row('1'), id: storageRoot + '/flat-uuid' }, [{ ...row('1'), id: storageRoot + '/flat-uuid' }]]
    ]) {
      const f = fixture(input);
      await expect(f.run()).resolves.toEqual(expected);
      expect(f.actions.getContainerUri).toHaveBeenCalledWith({ webId: owner }, { parentCtx: f.ctx });
      expect(f.actions.list).toHaveBeenCalledWith(
        {
          containerUri: container,
          filters: { [namespace + ownerProperty]: owner, [namespace + 'grantee']: app },
          webId: 'system'
        },
        // In the owner's own Pod, whichever Pod the caller is in.
        { parentCtx: f.ctx, meta: { dataset: 'alice' } }
      );
    }
  });
  test('missing or invalid scope never dispatches a storage lookup', async () => {
    for (const params of [
      { appUri: undefined },
      { podOwner: 'system' },
      { appUri: 'anon' },
      { appUri: 'https://user:pass@client.example/app' }
    ]) {
      const f = fixture([row('1')]);
      Object.assign(f.ctx.params, params);
      await expect(f.run()).resolves.toEqual([]);
      expect(f.ctx.call).not.toHaveBeenCalled();
      expect(f.actions.getContainerUri).not.toHaveBeenCalled();
      expect(f.actions.list).not.toHaveBeenCalled();
    }
    for (const bad of [
      null,
      'settings',
      container + '?query=1',
      other + '/data/grants',
      storageRoot + '-other/grants'
    ]) {
      const f = fixture([row('1')], bad);
      await expect(f.run()).rejects.toThrow('Incomplete SAI grant scope');
      expect(f.actions.list).not.toHaveBeenCalled();
    }
  });
  test('one malformed, cross-owner, duplicate or foreign record rejects the entire batch', async () => {
    for (const bad of [
      null,
      {},
      { ...row('2'), ['interop:' + ownerProperty]: other },
      { ...row('2'), 'interop:grantee': other },
      { ...row('2'), id: other + '/grant' },
      { ...row('2'), id: storageRoot + '-other/grant' },
      { ...row('2'), id: container + '%252fsecret' },
      { ...row('2'), '@id': container + '3' },
      row('1')
    ]) {
      const f = fixture([row('1'), bad]);
      await expect(f.run()).rejects.toThrow('Ambiguous or mismatched SAI grant scope');
    }
  });
});

test('single-need lookup also rejects malformed IDs and contradictory JSON-LD identity', async () => {
  const need = app + '/need';
  const ctx = { params: { podOwner: owner, appUri: app } };
  const row = {
    id: owner + '/data/grants/1',
    'interop:grantedBy': owner,
    'interop:grantee': app,
    'interop:hasAccessNeedGroup': need
  };
  const list = jest.fn(async () => ({ 'ldp:contains': row }));
  const read = () => findScopedRecord({ actions: { list } }, ctx, 'grantedBy', 'hasAccessNeedGroup', need);
  await expect(read()).resolves.toEqual(row);
  for (const patch of [{ id: 'not-a-uri' }, { '@id': owner + '/data/grants/2' }]) {
    list.mockResolvedValueOnce({ 'ldp:contains': { ...row, ...patch } });
    await expect(read()).rejects.toThrow('Ambiguous or mismatched SAI grant scope');
  }
});

describe('app registrations read from another Pod', () => {
  const registration = {
    id: owner + '/data/registration',
    'interop:registeredBy': owner,
    'interop:registeredAgent': app
  };
  const fixture = (contains: unknown) => {
    const ctx = { params: { podOwner: owner, appUri: app }, meta: { webId: other, dataset: 'bob' } };
    const actions = {
      getContainerUri: jest.fn(async () => owner + '/data/interop/application-registration'),
      list: jest.fn(async () => ({ 'ldp:contains': contains }))
    };
    return { ctx, actions, run: () => AppRegistrationsService.actions.getForApp.call({ actions }, ctx) };
  };
  test("lists the owner's container in the owner's Pod and leaves the caller in its own", async () => {
    const f = fixture([registration]);
    await expect(f.run()).resolves.toEqual(registration);
    expect(f.actions.list).toHaveBeenCalledWith(expect.objectContaining({ webId: 'system' }), {
      parentCtx: f.ctx,
      meta: { dataset: 'alice' }
    });
    expect(f.ctx.meta).toEqual({ webId: other, dataset: 'bob' });
  });
  test('a reader who is not a registered app gets no registration', async () => {
    await expect(fixture([]).run()).resolves.toBeUndefined();
  });
});
