// Required by config/config.js, which the provisioning service loads
process.env.SEMAPPS_AVAILABLE_LOCALES = process.env.SEMAPPS_AVAILABLE_LOCALES || 'en';
process.env.SEMAPPS_AUTH_RESERVED_USER_NAMES = process.env.SEMAPPS_AUTH_RESERVED_USER_NAMES || 'admin';

import type { Errors } from 'moleculer';

const { ServiceBroker }: typeof import('moleculer') = require('moleculer');
const {
  podDatasetNameProblem,
  isValidPodDatasetName
}: typeof import('../utils/pod-dataset-name.mts') = require('../utils/pod-dataset-name.mts');
const { checkUsername }: typeof import('../utils/username-checker.mts') = require('../utils/username-checker.mts');
const {
  audit,
  datasetNames
}: {
  audit: (names: string[]) => {
    total: number;
    invalid: { name: string; problem: string }[];
    legacySecure: string[];
  };
  datasetNames: (body: unknown) => string[];
} = require('../scripts/audit-pod-dataset-names.ts');

describe('Pod dataset names both Fuseki and Oxigraph accept', () => {
  test.each([
    'alice',
    'a',
    'alice.smith',
    'alice_smith',
    'alice-smith',
    'Alice',
    '_x',
    '-x',
    'x.',
    'a'.repeat(128),
    'settings'
  ])('accepts %s', name => expect(podDatasetNameProblem(name)).toBeNull());

  test.each([
    ['', 'empty'],
    ['.alice', 'starts with a dot'],
    ['a+b', 'has a character'],
    ['a b', 'has a character'],
    ['émile', 'has a character'],
    ['a/b', 'has a character'],
    ['a'.repeat(129), 'longer than 128'],
    [undefined, 'empty']
  ])('refuses %j', (name, reason) => {
    expect(podDatasetNameProblem(name)).toContain(reason);
    expect(isValidPodDatasetName(name)).toBe(false);
  });

  test('every username signup lets through is a valid dataset name', () => {
    const tries = [
      'alice',
      'a.b',
      'a_b',
      'a-b',
      'a+b',
      '.ab',
      'ab.',
      'a..b',
      'Bob',
      'x'.repeat(30),
      'x'.repeat(31),
      '123',
      'ab@cd'
    ];
    for (const name of tries) {
      const shapeOk = !checkUsername(name).reasons.some(r => r.startsWith('invalid'));
      if (shapeOk) expect([name, podDatasetNameProblem(name.toLowerCase())]).toEqual([name, null]);
    }
  });
});

describe('dataset provisioning refuses names Oxigraph refuses', () => {
  const provision = async (dataset: string) => {
    const broker = new ServiceBroker({ logger: false });
    const calls: string[] = [];
    broker.createService({
      name: 'triplestore',
      actions: { update: () => calls.push('update') }
    });
    broker.createService({
      name: 'triplestore.dataset',
      actions: {
        exist: () => {
          calls.push('exist');
          return true;
        }
      }
    });
    broker.createService(require('../services/core/dataset-provisioning.mts').DatasetProvisioningService);
    await broker.start();
    try {
      return {
        result: await broker.call<{ strategy: string }, { dataset: string }>(
          'dataset-provisioning.ensureSecureDataset',
          { dataset }
        ),
        calls
      };
    } catch (error) {
      return { error: error as Errors.MoleculerError, calls };
    } finally {
      await broker.stop();
    }
  };

  test.each(['a+b', '.alice'])('%s is refused before the store is touched', async dataset => {
    const { error, calls } = await provision(dataset);
    expect(error!.type).toBe('INVALID_DATASET_NAME');
    expect(calls).toEqual([]);
  });

  test('a valid name goes on to the store', async () => {
    const { result, calls } = await provision('alice');
    expect(result!.strategy).toBe('already_exists');
    expect(calls).toEqual(['exist', 'update']);
  });
});

describe('dataset name audit', () => {
  test("reads both stores' listing and reports invalid names and old Acl/Mirror datasets", () => {
    const names = datasetNames({
      datasets: [
        { 'ds.name': '/alice' },
        { 'ds.name': '/a+b' },
        { 'ds.name': '/.x' },
        { 'ds.name': '/alice' + 'Acl' },
        { 'ds.name': '/settings' }
      ]
    });
    expect(names).toEqual(['alice', 'a+b', '.x', 'aliceAcl', 'settings']);
    const result = audit(names);
    expect(result.total).toBe(5);
    expect(result.invalid.map(i => i.name)).toEqual(['a+b', '.x']);
    expect(result.legacySecure).toEqual(['aliceAcl']);
  });
});
