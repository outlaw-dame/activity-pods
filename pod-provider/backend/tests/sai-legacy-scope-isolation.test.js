const { DataAuthorizationsService: service } = require('../services/sai/data-authorizations.mts');
const { isLegacyWholeRegistrationAuthorization } = require('../services/utils/sai-v23-policy.mts');

const owner = 'https://provider.example/alice';
const app = 'https://app.example/client';
const container = owner + '/data/articles';
const resource = { type: 'interop:DataAuthorization', 'interop:dataOwner': owner,
  'interop:grantee': app, 'interop:registeredShapeTree': 'https://shapes.example/articles',
  'interop:hasDataRegistration': container, 'interop:scopeOfAuthorization': 'interop:All',
  'interop:accessMode': ['acl:Read', 'acl:Append'], 'interop:satisfiesAccessNeed': app + '/need' };

describe('legacy whole-registration authorization boundary', () => {
  const bad = [
    { 'interop:scopeOfAuthorization': undefined },
    { 'interop:scopeOfAuthorization': 'interop:SelectedFromRegistry' },
    { 'interop:scopeOfAuthorization': ['interop:All', 'interop:SelectedFromRegistry'] },
    { 'interop:hasDataInstance': owner + '/data/one' },
    { 'http://www.w3.org/ns/solid/interop#scopeOfAuthorization': 'interop:SelectedFromRegistry' },
    { 'interop:delegationAllowed': true }
  ];
  test.each(bad)('refuses unsupported authorization before any side effect: %j', async patch => {
    const invalid = { ...resource, ...patch };
    expect(isLegacyWholeRegistrationAuthorization(invalid)).toBe(false);
    const ctx = { params: { resource: invalid }, meta: {}, call: jest.fn() };
    await expect(service.hooks.before.post(ctx)).rejects.toMatchObject({ code: 'SAI_SCOPE_REFUSED' });
    expect(ctx.call).not.toHaveBeenCalled();
    const get = jest.fn(async () => invalid);
    await expect(service.hooks.before.delete.call({ actions: { get } }, ctx)).rejects.toMatchObject({ code: 'SAI_SCOPE_REFUSED' });
    expect(get).toHaveBeenCalledTimes(1);
    expect(ctx.call).not.toHaveBeenCalled();
    await expect(service.hooks.after.delete(ctx, { oldData: invalid })).rejects.toMatchObject({ code: 'SAI_SCOPE_REFUSED' });
    expect(ctx.call).not.toHaveBeenCalled();
  });
  test('valid All retains the existing projection and direct/default permission semantics', async () => {
    const ctx = { params: { resource }, meta: {}, call: jest.fn(async name =>
      name === 'data-registrations.generateFromShapeTree' ? container : undefined) };
    await service.hooks.before.post(ctx);
    expect(ctx.call).toHaveBeenCalledWith('webacl.resource.addRights', {
      resourceUri: container, additionalRights: { user: { uri: app, read: true, append: true, write: false },
        default: { user: { uri: app, read: true, append: true, write: false, control: false } } }, webId: 'system'
    });
    expect(ctx.call).toHaveBeenCalledWith('data-grants.post', expect.objectContaining({
      resource: expect.objectContaining({ 'interop:scopeOfGrant': 'interop:All' })
    }));
  });
});
