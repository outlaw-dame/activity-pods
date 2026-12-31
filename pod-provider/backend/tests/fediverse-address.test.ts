'use strict';

// A fediverse address on a domain of the person's own: when the domain counts, what WebFinger answers, and going back.

jest.mock('node-fetch', () => jest.fn());
jest.mock('@semapps/ldp', () => ({ getDatasetFromUri: (uri: string) => new URL(uri).pathname.split('/')[1] }));
jest.mock('@semapps/webfinger', () => ({ WebfingerService: { name: '__webfinger_stub__' } }));
jest.mock('../config/config', () => ({ BASE_URL: 'https://pod.example' }));
const fetchMock: jest.Mock = require('node-fetch');
const {
  ownAddressProblem,
  parseAcct
}: typeof import('../lib/fediverse-own-address.mts') = require('../lib/fediverse-own-address.mts');
const {
  FediverseAddressService
}: typeof import('../services/fediverse-address.service.mts') = require('../services/fediverse-address.service.mts');
const {
  ProviderWebfingerService
}: typeof import('../services/core/webfinger.mts') = require('../services/core/webfinger.mts');

const {
  FediverseAddressesStore
}: typeof import('../utils/fediverse-addresses-store.mts') = require('../utils/fediverse-addresses-store.mts');
const { shownAddress }: typeof import('../utils/shown-address.mts') = require('../utils/shown-address.mts');

interface Row {
  account: string;
  username: string;
  domain: string;
  state: string;
  failing_since: Date | null;
}
type Call = [string, Record<string, any>];

const WEB_ID = 'https://pod.example/alice';
const THREE_DAYS = 3 * 24 * 60 * 60 * 1000;

const answer = (body: unknown, status = 200, location: string | null = null) => ({
  ok: status >= 200 && status < 300,
  status,
  headers: { get: () => location },
  text: async () => (typeof body === 'string' ? body : JSON.stringify(body))
});
const jrd = (subject: string, href = WEB_ID) => ({
  subject,
  links: [{ rel: 'self', type: 'application/activity+json', href }]
});

beforeEach(() => fetchMock.mockReset().mockRejectedValue(new Error('no site')));

describe('whether a domain leads to the account', () => {
  const problem = () => ownAddressProblem('alice', 'alice.com', WEB_ID);

  test('follows the redirect that people set up, over https only', async () => {
    fetchMock
      .mockResolvedValueOnce(answer('', 301, 'https://pod.example/.well-known/webfinger?resource=x'))
      .mockResolvedValueOnce(answer(jrd('acct:Alice@alice.com')));
    expect(await problem()).toBeNull();
    expect(fetchMock.mock.calls[0]).toEqual([
      'https://alice.com/.well-known/webfinger?resource=acct%3Aalice%40alice.com',
      expect.objectContaining({ redirect: 'manual', agent: expect.any(Function) })
    ]);
    const [, { agent }] = fetchMock.mock.calls[1]!;
    expect(() => agent(new URL('http://pod.example/'))).toThrow();
    expect(() => agent(new URL('https://127.0.0.1/'))).toThrow();
  });

  test('says what is wrong', async () => {
    expect(await problem()).toBe('unreachable');
    for (const [given, expected] of [
      [answer('<html>'), 'not-found'],
      [answer('', 404), 'not-found'],
      [answer('', 502), 'unreachable'],
      [answer(jrd('acct:alice@alice.com', 'https://else.example/alice')), 'another-account'],
      // Other servers would go by the address the answer names.
      [answer(jrd('acct:alice@pod.example')), 'not-found'],
      [answer('', 302, 'https://alice.com/loop'), 'not-found']
    ] as const) {
      fetchMock.mockReset().mockResolvedValue(given);
      expect(await problem()).toBe(expected);
    }
    expect(fetchMock.mock.calls.length).toBeLessThanOrEqual(5);
  });

  test('reads addresses', () => {
    expect(parseAcct('acct:Alice@Alice.COM')).toEqual({ user: 'Alice', domain: 'alice.com' });
    for (const text of ['alice@alice.com', 'acct:alice', 'https://pod.example/alice', 'acct:a@b@c.com', null]) {
      expect(parseAcct(text)).toBeNull();
    }
  });
});

test('pages show the address the account states, but only one with its own name', () => {
  expect(shownAddress('alice', 'pod.example', undefined)).toBe('alice@pod.example');
  expect(shownAddress('alice', 'pod.example', 'alice@alice.com')).toBe('alice@alice.com');
  for (const made of ['support@bank.com', 'alice@<b>', 'alice@a.com@b.com', 'alice', 7]) {
    expect(shownAddress('alice', 'pod.example', made)).toBe('alice@pod.example');
  }
});

function service({
  rows = [] as Row[],
  problem = null as string | null,
  webfinger = undefined as string | undefined
} = {}) {
  const calls: Call[] = [];
  const call = jest.fn(async (action: string, params: Record<string, any> = {}): Promise<any> => {
    calls.push([action, params]);
    switch (action) {
      case 'auth.jwt.verifyServerSignedToken':
        if (params.token !== 'owner') throw new Error('bad token');
        return { webId: WEB_ID };
      case 'auth.account.findByWebId':
        return params.webId === WEB_ID ? { webId: WEB_ID, username: 'alice', email: 'a@mail.example' } : null;
      case 'activitypub.actor.get':
        return { id: WEB_ID, outbox: `${WEB_ID}/outbox`, followers: `${WEB_ID}/followers`, webfinger };
      case 'rate-limiter.check':
        return { allowed: true };
      default:
        return undefined;
    }
  });
  const store = {
    rows,
    active: async () => rows.find(row => row.state === 'active') ?? null,
    ofName: async (name: string) => rows.filter(row => row.username.toLowerCase() === name.toLowerCase()),
    want: jest.fn(async (account: string, username: string, domain: string) => {
      const known = rows.find(row => row.domain === domain);
      if (!known) rows.push({ account, username, domain, state: 'wanted', failing_since: null });
      else if (known.state !== 'active') known.state = 'wanted';
    }),
    use: jest.fn(async (_account: string, domain: string | null) => {
      for (const row of rows) if (row.state === 'active') row.state = 'former';
      for (const row of rows) if (row.domain === domain) row.state = 'active';
    }),
    due: async () => rows.filter(row => row.state === 'active'),
    looked: async (_account: string, domain: string, ok: boolean) => {
      const row = rows.find(candidate => candidate.domain === domain)!;
      row.failing_since = ok ? null : (row.failing_since ?? new Date());
      return row.failing_since;
    },
    forget: jest.fn(async () => undefined)
  };
  const { methods, actions } = FediverseAddressService as any;
  const self: Record<string, any> = {
    settings: {},
    broker: { call },
    logger: { info: jest.fn(), warn: jest.fn(), error: jest.fn() },
    store
  };
  for (const [name, method] of Object.entries(methods))
    self[name] = (method as (...args: unknown[]) => unknown).bind(self);
  self.problem = jest.fn(async () => problem);
  const run = (name: string, params: object = {}, token = 'owner') =>
    (actions[name].handler ?? actions[name]).call(self, {
      params,
      meta: { $headers: { authorization: `Bearer ${token}` } },
      call
    });
  const sent = (action: string) => calls.filter(([name]) => name === action).map(([, params]) => params);
  return { self, run, store, sent, call, calls };
}
const row = (domain: string, state: string, failing_since: Date | null = null): Row => ({
  account: WEB_ID,
  username: 'alice',
  domain,
  state,
  failing_since
});

describe('the owner', () => {
  test('uses a domain that leads here: the actor states it, and followers are told', async () => {
    const { run, store, sent, calls } = service();
    expect(await run('change', { domain: '@Alice.com' })).toEqual({ address: 'alice@alice.com' });
    expect(store.rows).toEqual([expect.objectContaining({ domain: 'alice.com', state: 'active' })]);
    const [patch] = sent('ldp.resource.patch');
    expect(patch!.triplesToRemove).toBeUndefined();
    expect(patch!.triplesToAdd[0]).toMatchObject({
      subject: { value: WEB_ID },
      predicate: { value: 'https://purl.archive.org/socialweb/webfinger#webfinger' },
      object: { value: 'alice@alice.com' }
    });
    const order = calls.map(([name]) => name);
    expect(order.indexOf('ldp.resource.patch')).toBeLessThan(order.indexOf('activitypub.outbox.post'));
    expect(sent('activitypub.outbox.post')).toEqual([
      expect.objectContaining({ type: 'Update', object: WEB_ID, to: [`${WEB_ID}/followers`, expect.any(String)] })
    ]);
    expect(await run('get')).toEqual({
      address: 'alice@alice.com',
      serverAddress: 'alice@pod.example',
      failing: false
    });
  });

  test('changes nothing while the domain does not lead here, but WebFinger answers for it already', async () => {
    const { run, store, sent } = service({ problem: 'not-found' });
    await expect(run('change', { domain: 'alice.com' })).rejects.toMatchObject({
      code: 400,
      type: 'FEDIVERSE_ADDRESS_NOT_PROVEN'
    });
    expect(store.use).not.toHaveBeenCalled();
    expect(sent('activitypub.outbox.post')).toEqual([]);
    expect(await run('check', { domain: 'alice.com' })).toMatchObject({
      problem: 'not-found',
      redirect: {
        from: 'https://alice.com/.well-known/webfinger',
        to: 'https://pod.example/.well-known/webfinger'
      }
    });
    expect(await run('forWebfinger', { resource: 'acct:alice@alice.com', host: 'pod.example' })).toEqual({
      resource: 'acct:alice@pod.example',
      subject: 'acct:alice@alice.com'
    });
  });

  test('goes back to the address of the server', async () => {
    const { run, sent } = service({ rows: [row('alice.com', 'active')], webfinger: 'alice@alice.com' });
    expect(await run('reset')).toEqual({ address: 'alice@pod.example' });
    const [patch] = sent('ldp.resource.patch');
    expect(patch!.triplesToAdd).toBeUndefined();
    expect(patch!.triplesToRemove[0].object.value).toBe('alice@alice.com');
    expect(sent('activitypub.outbox.post')).toHaveLength(1);
  });

  test('nobody else can, and this server itself or a name without a domain is refused', async () => {
    const { run, store } = service();
    await expect(run('change', { domain: 'alice.com' }, 'app')).rejects.toMatchObject({ code: 401 });
    for (const domain of ['pod.example', 'alice', 'alice.test', '10.0.0.1']) {
      await expect(run('change', { domain })).rejects.toMatchObject({ data: { problem: 'invalid' } });
    }
    expect(store.want).not.toHaveBeenCalled();
  });
});

test('a domain used before can be set up again', async () => {
  const { run } = service({ rows: [row('alice.com', 'former')], problem: 'not-found' });
  await run('check', { domain: 'alice.com' });
  expect(await run('forWebfinger', { resource: 'acct:alice@alice.com', host: 'pod.example' })).toMatchObject({
    subject: 'acct:alice@alice.com'
  });
  const queries: string[] = [];
  const store = new FediverseAddressesStore({
    query: async (text: string) => {
      queries.push(text);
      return { rows: [] };
    }
  } as never);
  await store.want(WEB_ID, 'alice', 'alice.com');
  expect(queries[0]).toMatch(/WHEN pod_fediverse_addresses\.state = 'active' THEN 'active' ELSE 'wanted' END/);
});

describe('WebFinger', () => {
  const rows = () => [row('alice.com', 'active'), row('old.com', 'former'), row('next.com', 'wanted')];
  const ask = async (resource: string, using = rows()) => {
    const { run } = service({ rows: using });
    const hooks = (ProviderWebfingerService as any).hooks;
    const self = { settings: { domainName: 'pod.example' }, logger: { debug: jest.fn() } };
    const ctx: any = {
      params: { resource },
      locals: {},
      call: async (action: string, params: object) =>
        action === 'fediverse-address.forWebfinger' ? run('forWebfinger', params) : []
    };
    await hooks.before.get.call(self, ctx);
    return [ctx.params.resource, (await hooks.after.get.call(self, ctx, jrd(ctx.params.resource))).subject];
  };

  test('answers for every address of the account and names the present one', async () => {
    const here = 'acct:alice@pod.example';
    const present = 'acct:alice@alice.com';
    expect(await ask(present)).toEqual([here, present]);
    expect(await ask(here)).toEqual([here, present]);
    expect(await ask('acct:alice@old.com')).toEqual([here, present]);
    // Being set up: the look from outside needs its own address back.
    expect(await ask('acct:alice@next.com')).toEqual([here, 'acct:alice@next.com']);
    expect(await ask('acct:alice@old.com', [row('old.com', 'former')])).toEqual([here, here]);
  });

  test('leaves everything else as it was', async () => {
    for (const resource of ['acct:alice@else.com', 'acct:bob@alice.com', 'acct:bob@pod.example']) {
      expect(await ask(resource)).toEqual([resource, resource]);
    }
    const hooks = (ProviderWebfingerService as any).hooks;
    const ctx: any = {
      params: { resource: 'acct:alice@pod.example' },
      call: async () => {
        throw new Error('no such service');
      }
    };
    await hooks.before.get.call({ settings: { domainName: 'pod.example' }, logger: { debug: jest.fn() } }, ctx);
    expect(ctx.params.resource).toBe('acct:alice@pod.example');
  });
});

describe('looking again', () => {
  test('puts back an address that an app dropped from the profile, and is silent when all is well', async () => {
    const dropped = service({ rows: [row('alice.com', 'active')] });
    await dropped.self.lookAgain();
    expect(dropped.sent('ldp.resource.patch')).toHaveLength(1);
    const well = service({ rows: [row('alice.com', 'active')], webfinger: 'alice@alice.com' });
    await well.self.lookAgain();
    expect(well.sent('ldp.resource.patch')).toEqual([]);
    expect(well.sent('activitypub.outbox.post')).toEqual([]);
  });

  test('goes back to the server address after three days, not at the first failure, and mails the owner', async () => {
    const short = service({ rows: [row('alice.com', 'active')], problem: 'unreachable' });
    await short.self.lookAgain();
    expect(short.store.use).not.toHaveBeenCalled();
    const long = service({
      rows: [row('alice.com', 'active', new Date(Date.now() - THREE_DAYS - 1000))],
      problem: 'another-account',
      webfinger: 'alice@alice.com'
    });
    await long.self.lookAgain();
    expect(long.store.use).toHaveBeenCalledWith(WEB_ID, null);
    expect(long.sent('activitypub.outbox.post')).toHaveLength(1);
    expect(long.sent('mail-notifications.send')[0]).toMatchObject({
      to: 'a@mail.example',
      data: { content: expect.stringContaining('@alice@pod.example') }
    });
  });

  test('tries again when the actor could not be written', async () => {
    const down = service({
      rows: [row('alice.com', 'active', new Date(Date.now() - THREE_DAYS - 1000))],
      problem: 'not-found'
    });
    down.self.write = jest.fn(async () => {
      throw new Error('store is down');
    });
    await down.self.lookAgain();
    expect(down.store.rows[0]!.state).toBe('active');
    expect(down.sent('mail-notifications.send')).toEqual([]);
  });

  test('forgets an account that is gone', async () => {
    const gone = service({ rows: [{ ...row('alice.com', 'active'), account: 'https://pod.example/gone' }] });
    await gone.self.lookAgain();
    expect(gone.store.forget).toHaveBeenCalled();
    expect(gone.self.problem).not.toHaveBeenCalled();
  });
});
