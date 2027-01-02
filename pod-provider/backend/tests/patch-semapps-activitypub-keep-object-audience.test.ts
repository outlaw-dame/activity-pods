'use strict';

const keep = require('../scripts/patch-semapps-activitypub-keep-object-audience.ts');
const { pristine, patchedChain, loadPatchedModule } = require('./support/apdm-semapps-1.3.6');

const PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';
const ALICE = 'https://pod.example/alice';
const BARE = {
  '@context': 'https://www.w3.org/ns/activitystreams',
  type: 'Note',
  attributedTo: ALICE,
  content: 'Hello'
};
const NOTE = { ...BARE, to: [PUBLIC], cc: [`${ALICE}/followers`] };

interface ObjectModule {
  actions: { wrap: { handler(ctx: { params: { activity: unknown } }): Promise<any> } };
}

describe('an object posted without its Create', () => {
  let service: ObjectModule;
  beforeAll(() => {
    service = loadPatchedModule('object', patchedChain().object);
  });
  afterEach(() => {
    delete process.env[keep.ENV];
  });
  const wrap = (activity: unknown) => service.actions.wrap.handler({ params: { activity } });

  test('keeps its audience, which the Create gets as well', async () => {
    const create = await wrap(NOTE);
    expect(create).toMatchObject({ type: 'Create', actor: ALICE, to: NOTE.to, cc: NOTE.cc });
    expect(create.object).toEqual(NOTE);
  });

  test('gets no audience it did not have', async () => {
    expect((await wrap(BARE)).object).toStrictEqual(BARE);
    const toOnly = { ...BARE, to: [PUBLIC] };
    expect((await wrap(toOnly)).object).toStrictEqual(toOnly);
  });

  test('a Create passes unchanged, and the switch gives back what SemApps does', async () => {
    const create = { type: 'Create', actor: ALICE, object: NOTE };
    expect(await wrap(create)).toBe(create);
    process.env[keep.ENV] = 'false';
    const { object } = await wrap(NOTE);
    expect(object).not.toHaveProperty('to');
    expect(object).not.toHaveProperty('cc');
  });

  test('is patched once, and a changed SemApps is refused', () => {
    const { source, changed } = keep.patchObject(pristine('object'));
    expect(changed).toBe(true);
    expect(keep.patchObject(source)).toEqual({ source, changed: false });
    expect(() => keep.patchObject(source.replace('object.cc = cc', 'object.cc = to'))).toThrow(/drifted/u);
    expect(() => keep.patchObject(pristine('object').replace(keep.BEFORE, ''))).toThrow(/refusing/u);
  });
});
