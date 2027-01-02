'use strict';

jest.mock('@semapps/crypto', () => ({ credentialsContext: [] }));

const {
  patchSynchronizer,
  MARKER,
  ENV,
  AFTER_HEAD,
  AFTER_TAIL
} = require('../scripts/patch-semapps-sync-create-reuse-dataset.ts');
const { assertModuleSyntax } = require('../scripts/lib/semapps-dist-patch.ts');
const { pristine, patchedChain, loadPatchedModule } = require('./support/apdm-semapps-1.3.6');

type ServiceMethod = (...args: unknown[]) => unknown;

// The parts of the patched SemApps synchronizer service schema these tests drive.
interface SynchronizerSchema {
  methods: { isValid: ServiceMethod; isLocal: ServiceMethod; replicatePublicVisibility: ServiceMethod };
  activities: {
    create: { onReceive(this: unknown, ctx: unknown, activity: unknown, recipientUri: string): Promise<unknown> };
  };
}

interface FakeSyncService {
  settings: Record<string, boolean>;
  logger: { warn(): void };
  broker: { call(name: string, params: unknown): Promise<unknown> };
  isValid?: ServiceMethod;
  isLocal?: ServiceMethod;
  replicatePublicVisibility?: ServiceMethod;
}

interface RecordedCall {
  name: string;
  params: unknown;
  options?: { meta?: { dataset?: string } };
}

function loadPatched(): SynchronizerSchema {
  return loadPatchedModule('synchronizer', patchedChain({ until: 'syncReuse' }).synchronizer);
}

const SENDER = 'https://pod.example/alice';
const RECIPIENT = 'https://pod.example/bob';
const NOTE = { id: 'https://other.example/notes/1', type: 'Note', content: 'hi' };
const ACTIVITY = { '@context': 'https://www.w3.org/ns/activitystreams', type: 'Create', actor: SENDER, object: NOTE };

function run(
  schema: SynchronizerSchema,
  meta: { webId?: string; dataset?: string },
  { accountExists = true }: { accountExists?: boolean } = {}
) {
  const brokerCalls: RecordedCall[] = [];
  const ctxCalls: RecordedCall[] = [];
  const service: FakeSyncService = {
    settings: { podProvider: true, mirrorGraph: false, synchronizeContainers: false, attachToLocalContainers: true },
    logger: { warn() {} },
    broker: {
      call: async (name: string, params: unknown) => {
        brokerCalls.push({ name, params });
        return accountExists ? { username: 'bob' } : null;
      }
    }
  };
  service.isValid = schema.methods.isValid.bind(service);
  service.isLocal = schema.methods.isLocal.bind(service);
  service.replicatePublicVisibility = schema.methods.replicatePublicVisibility.bind(service);
  const ctx = {
    meta,
    call: async (name: string, params: unknown, options?: RecordedCall['options']) => {
      ctxCalls.push({ name, params, options });
      if (name === 'ldp.remote.store') return { ...NOTE };
      if (name === 'type-registrations.findContainersUris') return ['https://pod.example/bob/data/notes'];
      if (name === 'activitypub.activity.isPublic') return true;
      return undefined;
    }
  };
  return schema.activities.create.onReceive
    .call(service, ctx, ACTIVITY, RECIPIENT)
    .then(() => ({ brokerCalls, ctxCalls }));
}

const UPSTREAM_SEQUENCE = [
  'ldp.remote.store',
  'activitypub.activity.isPublic',
  'webacl.resource.addRights',
  'type-registrations.findContainersUris',
  'ldp.container.attach'
];

describe('synchronizer Create dataset reuse patch (SemApps sync 1.3.6)', () => {
  let schema: SynchronizerSchema;
  beforeAll(() => {
    schema = loadPatched();
  });
  afterEach(() => {
    delete process.env[ENV];
  });

  test('kill switch (false) keeps the upstream account lookup and no dataset param', async () => {
    process.env[ENV] = 'false';
    const { brokerCalls, ctxCalls } = await run(schema, { webId: RECIPIENT, dataset: 'bob' });
    expect(brokerCalls.map(call => call.name)).toEqual(['auth.account.findByWebId']);
    const store = ctxCalls.find(call => call.name === 'ldp.remote.store');
    expect(store!.params).not.toHaveProperty('dataset');
    expect(ctxCalls.map(call => call.name)).toEqual(UPSTREAM_SEQUENCE);
  });

  test.each([undefined, 'true'])(
    'on (%p) with the side-effects meta skips the lookup and passes the dataset',
    async value => {
      if (value !== undefined) process.env[ENV] = value;
      const { brokerCalls, ctxCalls } = await run(schema, { webId: RECIPIENT, dataset: 'bob' });
      expect(brokerCalls).toEqual([]);
      const store = ctxCalls.find(call => call.name === 'ldp.remote.store');
      expect(store!.params).toMatchObject({ dataset: 'bob', webId: RECIPIENT, mirrorGraph: false });
      expect(ctxCalls.map(call => call.name)).toEqual(UPSTREAM_SEQUENCE);
      // replicatePublicVisibility (upstream db91c60b) still runs, with the slug dataset.
      expect(ctxCalls.find(call => call.name === 'webacl.resource.addRights')!.options!.meta!.dataset).toBe('bob');
    }
  );

  test('on without a matching meta falls back to the upstream checks', async () => {
    for (const meta of [{}, { webId: SENDER, dataset: 'alice' }, { webId: RECIPIENT, dataset: '' }]) {
      const { brokerCalls, ctxCalls } = await run(schema, meta);
      expect(brokerCalls.map(call => call.name)).toEqual(['auth.account.findByWebId']);
      expect(ctxCalls.find(call => call.name === 'ldp.remote.store')!.params).not.toHaveProperty('dataset');
    }
    const { ctxCalls } = await run(schema, {}, { accountExists: false });
    expect(ctxCalls).toEqual([]);
  });

  test('patch is exact, idempotent, valid ES module syntax and refuses drift', () => {
    const source = pristine('synchronizer');
    expect(source).not.toContain(MARKER);
    const once = patchSynchronizer(source);
    expect(once.changed).toBe(true);
    expect(() => assertModuleSyntax(once.source, 'test')).not.toThrow();
    expect(patchSynchronizer(once.source).changed).toBe(false);
    // The combined local write patch inserts its block between the two pinned halves.
    expect(patchSynchronizer(patchedChain().synchronizer).changed).toBe(false);
    expect(() =>
      patchSynchronizer(source.replace('mirrorGraph: this.settings.mirrorGraph,', 'mirrorGraph: true,'))
    ).toThrow(/refusing patch/u);
    expect(() =>
      patchSynchronizer(
        source.replace('await this.replicatePublicVisibility(ctx, activity, resourceUri, recipientUri);', 'void 0;')
      )
    ).toThrow(/refusing patch/u);
    expect(() => patchSynchronizer(once.source.replace('apdmDatasetParam = apdmDataset', 'x = apdmDataset'))).toThrow(
      /drifted/u
    );
    expect(() => patchSynchronizer(once.source.replace(AFTER_TAIL, `${AFTER_TAIL}\n${AFTER_HEAD}`))).toThrow(
      /drifted/u
    );
  });
});
