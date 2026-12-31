/**
 * Provider moderators' takedowns of single posts and whole spaces, with strikes the author can appeal.
 */
import type { Strike } from '../lib/post-takedowns.mts';

const shared = require('../middlewares/shared-remote-store.mts');
const takedowns = require('../lib/post-takedowns.mts');

const BASE = 'https://pods.example';
const MOD = `${BASE}/mod`;
const ALICE = `${BASE}/alice`;
const LOCAL_POST = `${ALICE}/data/post-1`;
const REMOTE_POST = 'https://mastodon.example/users/bob/statuses/1';
const AT_LOCAL = 'at://did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/3abc';
const SPACE = 'at:space/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/app.example.group/club';

// What the stand-in sidecar answers on a path; a status of 400 or more is a failure.
interface UpstreamAnswer {
  status?: number;
  [key: string]: unknown;
}

interface SetupOptions {
  upstream?: Record<string, UpstreamAnswer>;
  // The moderator and app an approved app acts for, and the permissions it was given.
  delegated?: { owner: string; clientId: string; permissions: string[] } | null;
  provider?: boolean;
}

interface SidecarCall {
  path: string;
  body: unknown;
  headers: Record<string, string>;
}

function setup({ upstream = {}, delegated = null, provider = true }: SetupOptions = {}) {
  const sidecarCalls: SidecarCall[] = [];
  // The sidecar's admin API, reached with fetch; its requests always carry headers.
  global.fetch = jest.fn(async (url: string, init: { body?: string; headers: Record<string, string> }) => {
    const path = String(url).replace('http://sidecar', '');
    const body = init.body ? JSON.parse(init.body) : null;
    sidecarCalls.push({ path, body, headers: init.headers });
    const answer = upstream[path] ?? { takedown: {} };
    return {
      ok: answer.status ? answer.status < 400 : true,
      status: answer.status ?? 200,
      text: async () => JSON.stringify(answer)
    };
  }) as unknown as typeof fetch;
  const cases = new Map<string, { id: string; subject: unknown; reporter?: string }>([
    ['01case', { id: '01case', subject: { kind: 'object', object: { activityPubObjectId: REMOTE_POST } } }]
  ]);
  const notices: Record<string, unknown>[] = [];
  const audit: { webId: string; type: string; details: Record<string, unknown> }[] = [];
  const saved: Record<string, unknown> = {};
  const svc = {
    settings: { mrfAdminBaseUrl: 'http://sidecar', mrfAdminToken: 'token', mrfTimeoutMs: 1000, baseUrl: BASE },
    logger: { warn: jest.fn(), info: jest.fn() },
    requireWebId: (ctx: { meta: { webId: string } }) => ctx.meta.webId,
    requireProvider: (webId: string) => {
      if (!provider || webId !== MOD) throw Object.assign(new Error('Provider access is required'), { code: 403 });
    },
    requireDelegatedModerationAccess: async (ctx: { meta: { webId: string } }, permission: string | string[]) => {
      if (delegated) {
        const wanted = ([] as string[]).concat(permission);
        if (!wanted.some(p => delegated.permissions.includes(p)))
          throw Object.assign(new Error('Forbidden'), { code: 403 });
        return { ownerWebId: delegated.owner, clientId: delegated.clientId };
      }
      return { ownerWebId: ctx.meta.webId, clientId: null };
    },
    createLocalModerationReport: jest.fn(async (_ctx, webId, input) => {
      const id = `case-${cases.size + 1}`;
      cases.set(id, { id, subject: input.subject, reporter: webId });
      return { case: { id } };
    }),
    findStoredModerationCaseById: (id: string) => cases.get(id) ?? null,
    patchStoredModerationCase: jest.fn(async (id, patch) => cases.set(id, { ...cases.get(id), ...patch })),
    emitPrivateModerationNotification: jest.fn(async (_ctx, principal, payload) =>
      notices.push({ principal, ...payload })
    ),
    recordAuditEvent: (webId: string, type: string, details: Record<string, unknown>) =>
      audit.push({ webId, type, details }),
    loadProviderData: async (key: string) => saved[key] ?? [],
    saveProviderData: async (key: string, data: unknown) => {
      saved[key] = data;
    }
  };
  // Each Delete posted, with its Moleculer params and meta.
  const outbox: { params: any; meta: any }[] = [];
  const removed: string[] = [];
  const call = jest.fn(async (action: string, params: any, opts?: any): Promise<unknown> => {
    if (action === 'ldp.resource.get') {
      if (params.resourceUri === LOCAL_POST) {
        return {
          id: LOCAL_POST,
          type: 'Note',
          attributedTo: ALICE,
          content: '<p>a <b>bad</b> post</p>',
          to: [`${ALICE}/followers`],
          cc: ['https://mastodon.example/users/bob'],
          published: '2026-12-20T00:00:00Z'
        };
      }
      return null;
    }
    if (action === 'activitypub.actor.get') return { id: params.actorUri, outbox: `${params.actorUri}/outbox` };
    if (action === 'activitypub.outbox.post') return outbox.push({ params, meta: opts.meta });
    if (action === 'mail-notifications.notify') return null;
    if (action === 'dataset-provisioning.ensureSecureDataset') return {};
    if (action === 'triplestore.update') return removed.push(params.query);
    if (action === 'triplestore.query') return [];
    return undefined;
  });
  const ctx = (data: Record<string, unknown>, extra = {}) => ({
    params: { data, ...extra },
    meta: { webId: MOD, $query: {} },
    call
  });
  // The takedown code keeps its strikes on the service.
  const service = svc as typeof svc & { _moderationStrikes?: Strike[] };
  return { svc: service, ctx, sidecarCalls, notices, audit, outbox, removed, cases, call };
}

afterEach(() => {
  shared.defaultState.removed = undefined;
});

describe('single-post takedowns', () => {
  test("one of our users' post is deleted from their outbox to its own recipients, and the author is told", async () => {
    const t = setup();
    const { strike } = await takedowns.takeDownPost(
      t.svc,
      t.ctx({ target: { apObjectId: LOCAL_POST }, reason: 'harassment' })
    );
    expect(t.outbox).toHaveLength(1);
    expect(t.outbox[0]!.params).toMatchObject({
      collectionUri: `${ALICE}/outbox`,
      type: 'Delete',
      actor: ALICE,
      object: LOCAL_POST,
      to: [`${ALICE}/followers`],
      cc: ['https://mastodon.example/users/bob']
    });
    expect(t.outbox[0]!.meta.webId).toBe(ALICE);
    expect(t.sidecarCalls).toEqual([]);
    expect(strike).toMatchObject({
      authorWebId: ALICE,
      status: 'active',
      snapshot: { type: 'Note', text: 'a bad post' }
    });
    // The moderator opened the report themselves.
    expect(t.svc.createLocalModerationReport).toHaveBeenCalledWith(
      expect.anything(),
      MOD,
      expect.objectContaining({ subject: expect.objectContaining({ kind: 'object' }) })
    );
    expect(t.notices).toEqual([
      expect.objectContaining({ principal: ALICE, kind: 'moderation.post.removed', strikeId: strike.id })
    ]);
    expect(t.call).toHaveBeenCalledWith('mail-notifications.notify', expect.objectContaining({ recipientUri: ALICE }));
  });

  test("a post from another fediverse server leaves every Pod's store for good, then the sidecar keeps it out", async () => {
    const t = setup();
    const { strike } = await takedowns.takeDownPost(
      t.svc,
      t.ctx({ target: { apObjectId: REMOTE_POST }, sourceCaseId: '01case' })
    );
    expect(t.removed.join('\n')).toContain(`<${REMOTE_POST}> <${shared.REMOVED_BY_MODERATOR}>`);
    expect(t.sidecarCalls).toEqual([
      expect.objectContaining({
        path: '/internal/admin/moderation/post-takedowns',
        body: { target: { apObjectId: REMOTE_POST }, caseId: '01case' }
      })
    ]);
    expect(t.sidecarCalls[0]!.headers['X-Provider-Actor']).toBe(MOD);
    expect(strike.authorWebId).toBeNull();
    expect(t.notices).toEqual([]);
    expect(t.svc.patchStoredModerationCase).toHaveBeenCalledWith(
      '01case',
      expect.objectContaining({ status: 'resolved' })
    );
  });

  test('if the sidecar fails, a fediverse post still leaves our Pods and the strike says what is left; an ATProto record fails', async () => {
    const t = setup({
      upstream: { '/internal/admin/moderation/post-takedowns': { status: 503, error: { message: 'down' } } }
    });
    const { strike } = await takedowns.takeDownPost(t.svc, t.ctx({ target: { apObjectId: REMOTE_POST } }));
    expect(strike.incomplete).toMatch(/^sidecar: /);
    expect(t.removed.join('\n')).toContain(shared.REMOVED_BY_MODERATOR);
    await expect(takedowns.takeDownPost(t.svc, t.ctx({ target: { atUri: AT_LOCAL } }))).rejects.toMatchObject({
      code: 502
    });
  });

  test('a hidden recipient of the post stays hidden in the Delete', async () => {
    const t = setup();
    const original = t.call.getMockImplementation();
    t.call.mockImplementation(async (action, params, opts) =>
      action === 'ldp.resource.get'
        ? {
            id: LOCAL_POST,
            type: 'Note',
            attributedTo: ALICE,
            to: ['https://x.example/u/a'],
            bto: ['https://x.example/u/secret']
          }
        : original!(action, params, opts)
    );
    await takedowns.takeDownPost(t.svc, t.ctx({ target: { apObjectId: LOCAL_POST } }));
    expect(t.outbox[0]!.params).toMatchObject({ to: ['https://x.example/u/a'], bto: ['https://x.example/u/secret'] });
    expect(t.outbox[0]!.params).not.toHaveProperty('cc');
  });

  test('an ATProto record goes to the sidecar, which names our author; they are told', async () => {
    const t = setup({
      upstream: { '/internal/admin/moderation/post-takedowns': { takedown: { authorWebId: ALICE } } }
    });
    const { strike } = await takedowns.takeDownPost(t.svc, t.ctx({ target: { atUri: AT_LOCAL } }));
    expect(strike.authorWebId).toBe(ALICE);
    expect(t.notices[0]).toMatchObject({ principal: ALICE });
  });

  test('a moderator doesn’t settle a report about themself with a takedown', async () => {
    const t = setup();
    const target = { apObjectId: `${MOD}/data/note/1` };
    const own = await t.svc.createLocalModerationReport(null, ALICE, {
      subject: { kind: 'object', object: { activityPubObjectId: target.apObjectId } }
    });
    const refused = { type: 'MODERATION_OWN_CASE' };
    const sourceCaseId = own.case.id;
    await expect(takedowns.takeDownPost(t.svc, t.ctx({ target, sourceCaseId }))).rejects.toMatchObject(refused);
    await expect(
      takedowns.setSpaceTakedown(t.svc, t.ctx({ space: SPACE, hidden: true, sourceCaseId }))
    ).rejects.toMatchObject(refused);
    expect(t.svc.patchStoredModerationCase).not.toHaveBeenCalled();
  });

  test('a report about another post, encrypted Chat and bad targets are refused', async () => {
    const t = setup();
    await expect(
      takedowns.takeDownPost(
        t.svc,
        t.ctx({ target: { apObjectId: 'https://other.example/notes/9' }, sourceCaseId: '01case' })
      )
    ).rejects.toMatchObject({ type: 'CASE_MISMATCH' });
    await expect(
      takedowns.takeDownPost(t.svc, t.ctx({ target: { apObjectId: `${ALICE}/mls-messages/abc` } }))
    ).rejects.toMatchObject({ type: 'CHAT_NOT_MODERATABLE' });
    await expect(
      takedowns.takeDownPost(t.svc, t.ctx({ target: { apObjectId: 'https://x.example/mls-messages/abc' } }))
    ).rejects.toMatchObject({ type: 'CHAT_NOT_MODERATABLE' });
    for (const target of [
      {},
      { atUri: 'at://nope' },
      { apObjectId: 'ftp://x.example/1' },
      { atUri: AT_LOCAL, apObjectId: REMOTE_POST }
    ]) {
      await expect(takedowns.takeDownPost(t.svc, t.ctx({ target }))).rejects.toMatchObject({ code: 400 });
    }
    expect(t.outbox).toEqual([]);
  });

  test('only a provider moderator, or an app they approved for moderation writes, can act', async () => {
    const outsider = setup({ provider: false });
    await expect(
      takedowns.takeDownPost(outsider.svc, outsider.ctx({ target: { atUri: AT_LOCAL } }))
    ).rejects.toMatchObject({ code: 403 });
    const reader = setup({
      delegated: { owner: MOD, clientId: 'https://app.example', permissions: ['read:moderation'] }
    });
    await expect(takedowns.takeDownPost(reader.svc, reader.ctx({ target: { atUri: AT_LOCAL } }))).rejects.toMatchObject(
      { code: 403 }
    );
    const app = setup({
      delegated: { owner: MOD, clientId: 'https://app.example', permissions: ['write:moderation'] }
    });
    const { strike } = await takedowns.takeDownPost(app.svc, app.ctx({ target: { atUri: AT_LOCAL } }));
    expect(strike).toMatchObject({ appliedBy: MOD, clientId: 'https://app.example' });
  });
});

describe('space takedowns', () => {
  test('a space is hidden with a strike for its owner, and shown again, which lifts it', async () => {
    const t = setup({
      upstream: { '/internal/admin/moderation/space-takedowns': { takedown: { authorWebId: ALICE }, changed: true } }
    });
    const hidden = await takedowns.setSpaceTakedown(t.svc, t.ctx({ space: SPACE, hidden: true, reason: 'spam ring' }));
    expect(hidden.strike).toMatchObject({ kind: 'space', authorWebId: ALICE, status: 'active' });
    expect(t.notices.at(-1)).toMatchObject({ principal: ALICE, kind: 'moderation.space.hidden' });
    const again = await takedowns.setSpaceTakedown(t.svc, t.ctx({ space: SPACE, hidden: true }));
    expect(again.strike.id).toBe(hidden.strike.id);
    // Posts taken down later don't push the space out of the list it is shown again from.
    await takedowns.takeDownPost(t.svc, t.ctx({ target: { apObjectId: LOCAL_POST } }));
    const listed = await takedowns.listStrikes(t.svc, {
      ...t.ctx({}),
      meta: { webId: MOD, $query: { status: 'active', kind: 'space', limit: '1' } }
    });
    expect(listed.strikes.map((s: Strike) => s.id)).toEqual([hidden.strike.id]);
    const shown = await takedowns.setSpaceTakedown(t.svc, t.ctx({ space: SPACE, hidden: false }));
    expect(shown.strike).toMatchObject({ id: hidden.strike.id, status: 'lifted' });
    expect(t.notices.at(-1)).toMatchObject({ kind: 'moderation.space.shown' });
    await expect(takedowns.setSpaceTakedown(t.svc, t.ctx({ space: 'at://x', hidden: true }))).rejects.toMatchObject({
      code: 400
    });
  });
});

describe('strikes and appeals', () => {
  test('the author sees their strike, appeals once within 20 days, and an upheld appeal lifts it', async () => {
    const t = setup();
    const { strike } = await takedowns.takeDownPost(t.svc, t.ctx({ target: { apObjectId: LOCAL_POST } }));
    const asAlice = (data: Record<string, unknown>) => ({
      ...t.ctx(data, { id: strike.id }),
      meta: { webId: ALICE, $query: {} }
    });
    const own = await takedowns.listOwnStrikes(t.svc, asAlice({}));
    expect(own.strikes).toEqual([expect.objectContaining({ id: strike.id, appealOpen: true })]);
    expect(own.strikes[0]).not.toHaveProperty('appliedBy');
    expect(own.strikes[0]).not.toHaveProperty('caseId');
    await takedowns.appealStrike(t.svc, asAlice({ text: 'It was satire.' }));
    await expect(takedowns.appealStrike(t.svc, asAlice({ text: 'again' }))).rejects.toMatchObject({
      type: 'ALREADY_APPEALED'
    });
    const pending = await takedowns.listStrikes(t.svc, {
      ...t.ctx({}),
      meta: { webId: MOD, $query: { status: 'appealed' } }
    });
    expect(pending.strikes.map((s: Strike) => s.id)).toEqual([strike.id]);
    const { strike: decided } = await takedowns.decideAppeal(
      t.svc,
      t.ctx({ uphold: true, note: 'Fair.' }, { id: strike.id })
    );
    expect(decided).toMatchObject({ status: 'lifted', appeal: { decision: 'upheld', note: 'Fair.' } });
    expect(t.notices.at(-1)).toMatchObject({ principal: ALICE, kind: 'moderation.appeal.upheld' });
    // A deleted post is not brought back.
    expect(t.outbox).toHaveLength(1);
    await expect(takedowns.decideAppeal(t.svc, t.ctx({ uphold: false }, { id: strike.id }))).rejects.toMatchObject({
      code: 409
    });
  });

  test('someone else cannot see or appeal a strike, and the window closes after 20 days', async () => {
    const t = setup();
    const { strike } = await takedowns.takeDownPost(t.svc, t.ctx({ target: { apObjectId: LOCAL_POST } }));
    const asBob = { ...t.ctx({ text: 'mine?' }, { id: strike.id }), meta: { webId: `${BASE}/bob`, $query: {} } };
    expect((await takedowns.listOwnStrikes(t.svc, asBob)).strikes).toEqual([]);
    await expect(takedowns.appealStrike(t.svc, asBob)).rejects.toMatchObject({ code: 404 });
    t.svc._moderationStrikes![0]!.createdAt = new Date(Date.now() - takedowns.APPEAL_WINDOW_MS - 1000).toISOString();
    const asAlice = { ...t.ctx({ text: 'late' }, { id: strike.id }), meta: { webId: ALICE, $query: {} } };
    await expect(takedowns.appealStrike(t.svc, asAlice)).rejects.toMatchObject({ type: 'APPEAL_CLOSED' });
  });

  test('a post URL on this server is owned by its first path segment', () => {
    expect(takedowns.localOwnerOf(BASE, LOCAL_POST)).toBe(ALICE);
    expect(takedowns.localOwnerOf(BASE, REMOTE_POST)).toBeNull();
    expect(takedowns.localOwnerOf('', LOCAL_POST)).toBeNull();
  });
});
