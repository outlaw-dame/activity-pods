jest.mock('../config/config', () => ({ BASE_URL: 'https://pods.example' }));

const { OauthApiService: serviceDefinition } = require('../services/oauth/oauth-api.service.mts');

const DID = `did:plc:${'d'.repeat(24)}`;
const WEBID = 'https://pods.example/testr2';

function service() {
  const svc: Record<string, unknown> = {};
  for (const [name, fn] of Object.entries<(...args: unknown[]) => unknown>(serviceDefinition.methods)) {
    svc[name] = fn.bind(svc);
  }
  return svc as { accountUsernameFor: (ctx: unknown, typed: string) => Promise<string> };
}

function ctx(calls: string[][]) {
  return {
    call: jest.fn(async (action: string, params: Record<string, string>) => {
      calls.push([action, Object.values(params)[0]!]);
      if (action === 'identitybindings.getByHandle')
        return params.atprotoHandle === 'testr2.pods.example' ? { webId: WEBID } : null;
      if (action === 'identitybindings.getByDid') return params.atprotoDid === DID ? { webId: WEBID } : null;
      if (action === 'auth.account.findByWebId') return params.webId === WEBID ? { username: 'testr2' } : null;
      throw new Error(`unexpected ${action}`);
    })
  };
}

describe('signing in on the approval page with a handle or DID', () => {
  it('maps a handle, with or without @ and in any case, to the account username', async () => {
    const calls: string[][] = [];
    const svc = service();
    expect(await svc.accountUsernameFor(ctx(calls), 'testr2.pods.example')).toBe('testr2');
    expect(await svc.accountUsernameFor(ctx(calls), '@TestR2.pods.example')).toBe('testr2');
    expect(calls).toContainEqual(['identitybindings.getByHandle', 'testr2.pods.example']);
  });

  it('maps an ATProto DID, as apps send it in login_hint', async () => {
    expect(await service().accountUsernameFor(ctx([]), DID)).toBe('testr2');
  });

  it('leaves usernames, emails and unknown handles as typed, without lookups for the first two', async () => {
    const calls: string[][] = [];
    const svc = service();
    expect(await svc.accountUsernameFor(ctx(calls), 'testr2')).toBe('testr2');
    expect(await svc.accountUsernameFor(ctx(calls), 'someone@mail.example')).toBe('someone@mail.example');
    expect(calls).toEqual([]);
    expect(await svc.accountUsernameFor(ctx(calls), 'nobody.pods.example')).toBe('nobody.pods.example');
  });

  it('falls back to what was typed when a lookup fails', async () => {
    const failing = { call: jest.fn(async () => Promise.reject(new Error('down'))) };
    expect(await service().accountUsernameFor(failing, 'testr2.pods.example')).toBe('testr2.pods.example');
  });
});
