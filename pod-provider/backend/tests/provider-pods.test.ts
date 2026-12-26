/** The provider's Pods page: incidents per Pod, and disabling and enabling one. */
process.env.SEMAPPS_AVAILABLE_LOCALES ||= 'en';
process.env.SEMAPPS_AUTH_RESERVED_USER_NAMES ||= '';
const { UserSettingsApiService: definition } = require('../services/dashboard/user-settings-api.service.mts');
const { countOpenIncidents } = require('../lib/provider-pods.mts');

const HOST = 'https://pods.example.org';
const [PROVIDER, ALICE, BOB, GROUP] = ['host', 'alice', 'bob', 'club'].map(name => `${HOST}/${name}`) as
  [string, string, string, string];

describe('countOpenIncidents', () => {
  const report = (subject: object, status = 'open') => ({ status, subject });

  test('counts open cases about the account or its posts, whichever identity the report names', async () => {
    const lookups: string[] = [];
    const counts = await countOpenIncidents(
      [
        report({ kind: 'account', actor: { webId: `${ALICE}#me` } }),
        report({ kind: 'account', actor: { activityPubActorUri: ALICE } }),
        report({ kind: 'object', owner: { canonicalAccountId: ALICE } }),
        report({ kind: 'object', owner: { did: 'did:plc:bob' } }),
        report({ kind: 'account', actor: { did: 'did:plc:bob' } }),
        // Closed, about someone elsewhere, or with nobody named.
        report({ kind: 'account', actor: { webId: ALICE } }, 'resolved'),
        report({ kind: 'account', actor: { webId: ALICE } }, 'dismissed'),
        report({ kind: 'account', actor: { did: 'did:plc:elsewhere' } }),
        report({ kind: 'account', actor: { activityPubActorUri: 'https://remote.example/alice' } }),
        report({ kind: 'object' })
      ],
      [ALICE, BOB],
      async (did: string) => {
        lookups.push(did);
        if (did === 'did:plc:elsewhere') throw new Error('not found');
        return BOB;
      }
    );
    expect(counts).toEqual(new Map([[ALICE, 3], [BOB, 2]]));
    expect(lookups).toEqual(['did:plc:bob', 'did:plc:elsewhere']);
  });
});

describe('disabling a Pod', () => {
  function setup() {
    const accounts = [
      { webId: PROVIDER, username: 'host' },
      { webId: ALICE, username: 'alice' },
      { webId: BOB, username: 'bob', deletedAt: '2026-12-01T00:00:00.000Z' },
      { webId: GROUP, username: 'club', group: true, owner: ALICE }
    ];
    const log: string[] = [];
    const failing = new Set<string>();
    const service = {
      settings: { auditLogMaxEntries: 500, podDisableSettleMs: 0 },
      logger: { warn: jest.fn(), info: jest.fn(), debug: jest.fn() },
      _auditLog: [] as { action: string }[],
      _moderationCases: [],
      ...definition.methods,
      providerActors: new Set([PROVIDER]),
      saveProviderData: jest.fn().mockResolvedValue(undefined)
    };
    const call = async (action: string, params: { webId?: string; query?: string }) => {
      if (action === 'auth.account.findByWebId') return accounts.find(account => account.webId === params.webId) ?? null;
      log.push(action);
      if (failing.has(action)) throw new Error('unavailable');
      if (action === 'triplestore.update') log.push(/INSERT/.test(params.query!) ? 'marked' : 'cleared');
      return action === 'triplestore.query' ? [] : { ok: true };
    };
    const run = (name: 'providerDisablePod' | 'providerEnablePod', webId: unknown, caller = PROVIDER) =>
      definition.actions[name].call(service, { params: { webId }, meta: { webId: caller }, call });
    return { run, log, failing, service };
  }

  test('signs ATProto apps out, marks the Pod, signs out again, and records it', async () => {
    const t = setup();
    await expect(t.run('providerDisablePod', ALICE)).resolves.toEqual({ webId: ALICE, disabled: true });
    const signOut = 'app-passwords-api.revokeAtprotoSessions';
    expect(t.log).toEqual([signOut, 'triplestore.update', 'marked', signOut]);
    await expect(t.run('providerEnablePod', ALICE)).resolves.toEqual({ webId: ALICE, disabled: false });
    expect(t.log.at(-1)).toBe('cleared');
    expect(t.service._auditLog.map((entry: { action: string }) => entry.action)).toEqual(['disable_pod', 'enable_pod']);
  });

  test('changes nothing when ATProto apps cannot be signed out', async () => {
    const t = setup();
    t.failing.add('app-passwords-api.revokeAtprotoSessions');
    await expect(t.run('providerDisablePod', ALICE)).rejects.toThrow('unavailable');
    expect(t.log).not.toContain('marked');
    expect(t.service._auditLog).toEqual([]);
  });

  test.each([
    ['an ordinary user', ALICE, ALICE, 403],
    ['their own Pod', PROVIDER, PROVIDER, 409],
    ['a group', GROUP, PROVIDER, 409],
    ['a deleted Pod', BOB, PROVIDER, 404],
    ['an unknown Pod', `${HOST}/nobody`, PROVIDER, 404],
    ['no Pod', undefined, PROVIDER, 400]
  ])('refuses %s', async (_what, target, caller, code) => {
    const t = setup();
    await expect(t.run('providerDisablePod', target, caller)).rejects.toMatchObject({ code });
    expect(t.log).toEqual([]);
  });
});
