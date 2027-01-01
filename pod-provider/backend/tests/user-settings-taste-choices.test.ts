const { UserSettingsApiService: serviceDefinition } = require('../services/dashboard/user-settings-api.service.mts');

const ALICE = 'http://localhost:3000/alice/profile/card#me';
const APP = 'https://memory.example/app';
const KEPT = 'http://localhost:3000/alice/data/settings/preferences/taste';
const BSKY = 'at://did:plc:bob/app.bsky.feed.post/3kabc';
const NOTE = 'https://social.example/@carol/113';
const DAY = 24 * 60 * 60 * 1000;

interface Choice {
  post: string;
  event: string;
  reason: string | null;
  at: string;
}

function setUp(stored: Choice[] | null = null, unreadable = 0) {
  let kept: { '@id': string; category: string; value: string } | null = stored && {
    '@id': KEPT,
    category: 'taste-choices-v1',
    value: JSON.stringify({ version: 'v1', choices: stored })
  };
  const other = { '@id': `${KEPT}-other`, category: 'followed-hashtags-v1', value: '{"hashtags":[{"tag":"cats"}]}' };
  const service = {
    settings: {},
    logger: { warn: jest.fn(), info: jest.fn(), error: jest.fn() },
    ...serviceDefinition.methods,
    listByContainer: async (
      _ctx: unknown,
      _webId: string,
      _container: string,
      options: { unread: { count: number } }
    ) => {
      options.unread.count += unreadable;
      return kept ? [other, kept] : [other];
    },
    createSettingsResource: jest.fn(
      async (_ctx: unknown, _webId: string, _container: string, data: { category: string; value: string }) => {
        kept = { '@id': KEPT, ...data };
        return KEPT;
      }
    )
  };
  const call = jest.fn(async (action: string, params: any) => {
    if (action === 'identitybindings.getByCanonicalAccountId') return { canonicalAccountId: params.canonicalAccountId };
    if (action !== 'ldp.resource.put') throw new Error(`Unexpected action call: ${action}`);
    kept = { '@id': params.resourceUri, category: params.resource.category, value: params.resource.value };
    return true;
  });
  const run = (action: string, data?: unknown, meta: Record<string, unknown> = { webId: ALICE }) =>
    serviceDefinition.actions[action].call(service, { meta, params: data === undefined ? {} : { data }, call });
  return { service, call, run, stored: () => (kept ? JSON.parse(kept.value).choices : null) };
}

describe('user-settings taste choices', () => {
  test('keeps choices on posts of both networks, newest first, one for each post', async () => {
    const { run, stored } = setUp();
    await run('saveTasteChoice', { post: BSKY, event: 'more' });
    await run('saveTasteChoice', { post: NOTE, event: 'less', reason: 'person' });
    const { data } = await run('saveTasteChoice', { post: BSKY, event: 'less', reason: 'topic' });
    expect(data.canonicalAccountId).toBe(ALICE);
    expect(data.choices.map(({ post, event, reason }: Choice) => [post, event, reason])).toEqual([
      [BSKY, 'less', 'topic'],
      [NOTE, 'less', 'person']
    ]);
    expect(stored()).toEqual(data.choices);
    expect((await run('listTasteChoices')).data.choices).toEqual(data.choices);
  });

  test('choices made at once are all kept', async () => {
    const { run, stored } = setUp();
    await Promise.all([1, 2, 3, 4].map(n => run('saveTasteChoice', { post: `${BSKY}${n}`, event: 'more' })));
    expect(stored()).toHaveLength(4);
  });

  test('takes back one choice, or all of them', async () => {
    const at = new Date().toISOString();
    const { run, stored } = setUp([
      { post: BSKY, event: 'more', reason: null, at },
      { post: NOTE, event: 'less', reason: null, at }
    ]);
    expect((await run('removeTasteChoice', { post: BSKY })).data.choices.map((item: Choice) => item.post)).toEqual([
      NOTE
    ]);
    expect((await run('removeTasteChoice', { all: true })).data.choices).toEqual([]);
    expect(stored()).toEqual([]);
  });

  test('a choice is gone after 90 days, and the newest 500 are kept', async () => {
    const now = Date.now();
    const old = { post: NOTE, event: 'less', reason: null, at: new Date(now - 91 * DAY).toISOString() };
    const many = Array.from({ length: 500 }, (_, n) => ({
      post: `${BSKY}${n}`,
      event: 'more',
      reason: null,
      at: new Date(now - n * 1000).toISOString()
    }));
    const { run, stored } = setUp([...many, old]);
    expect((await run('listTasteChoices')).data.choices).toHaveLength(500);
    await run('saveTasteChoice', { post: BSKY, event: 'less' });
    expect(stored()).toHaveLength(500);
    expect(stored()[0].post).toBe(BSKY);
    expect(stored().some(({ post }: Choice) => post === NOTE || post === `${BSKY}499`)).toBe(false);
  });

  test('listing deletes what is past its days, writes nothing otherwise, and answers even if that fails', async () => {
    const at = (days: number) => new Date(Date.now() - days * DAY).toISOString();
    const mine = { post: BSKY, event: 'more', reason: null, at: at(1) };
    const old = { post: NOTE, event: 'less', reason: null, at: at(91) };
    const { run, call, stored } = setUp([mine, old]);
    const works = call.getMockImplementation()!;
    call.mockImplementation(async (action: string, params: unknown) => {
      if (action === 'ldp.resource.put') throw new Error('no answer');
      return works(action, params);
    });
    expect((await run('listTasteChoices')).data.choices).toEqual([mine]);
    call.mockImplementation(works);
    expect(stored()).toHaveLength(2);
    expect((await run('listTasteChoices')).data.choices).toEqual([mine]);
    expect(stored()).toEqual([mine]);
    call.mockClear();
    await run('listTasteChoices');
    expect(call).not.toHaveBeenCalledWith('ldp.resource.put', expect.anything());
  });

  test('refuses what is not a choice, and writes nothing', async () => {
    const { run, call, service } = setUp();
    for (const data of [
      { post: 'javascript:alert(1)', event: 'more' },
      { post: 'https://user:secret@social.example/1', event: 'more' },
      { post: 'at://did:plc:bob/app.bsky.feed.generator/cats', event: 'more' },
      { post: `https://social.example/${'a'.repeat(2048)}`, event: 'more' },
      { post: BSKY, event: 'maybe' },
      { post: BSKY, event: 'less', reason: 'mood' }
    ]) {
      await expect(run('saveTasteChoice', data)).rejects.toMatchObject({ code: 400 });
    }
    await expect(run('removeTasteChoice', {})).rejects.toMatchObject({ code: 400 });
    expect(call).not.toHaveBeenCalledWith('ldp.resource.put', expect.anything());
    expect(service.createSettingsResource).not.toHaveBeenCalled();
  });

  test('a list that could not be read is never taken for an empty one', async () => {
    const { run, service } = setUp(null, 1);
    await expect(run('saveTasteChoice', { post: BSKY, event: 'more' })).rejects.toMatchObject({ code: 503 });
    expect(service.createSettingsResource).not.toHaveBeenCalled();
  });

  test("an app reads and changes the owner's choices only with the owner's approval for each", async () => {
    const { run, service } = setUp();
    Object.assign(service, { findAppConsentForClient: async () => null, appSpecialRightPermissions: async () => [] });
    const app = (scope: string) => ({ webId: APP, impersonatedUser: ALICE, tokenPayload: { scope } });
    await expect(run('listTasteChoices', undefined, app('openid webid'))).rejects.toMatchObject({ code: 403 });
    const choice = { post: BSKY, event: 'more' };
    await expect(run('saveTasteChoice', choice, app('openid read:moderation'))).rejects.toMatchObject({ code: 403 });
    await expect(run('removeTasteChoice', { all: true }, app('openid read:moderation'))).rejects.toMatchObject({
      code: 403
    });
    const saved = await run('saveTasteChoice', choice, app('openid write:moderation'));
    expect(saved.data).toMatchObject({ canonicalAccountId: ALICE, choices: [choice] });
  });
});
