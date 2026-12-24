// Push waits whenever a muted or blocked account isn't known yet; the Activity list doesn't.
const UserSettingsApiService = require('../services/dashboard/user-settings-api.service.mts').default;

const { methods } = UserSettingsApiService;

const service = () => {
  const s = { _fediverseHandleActors: new Map() };
  for (const name of Object.keys(methods)) s[name] = methods[name].bind(s);
  return s;
};

describe('fediverse handles in mutes and blocks, for push', () => {
  test('a found account and a handle that names no account both count as done', async () => {
    const s = service();
    const ctx = {
      call: async (_action, { subject }) =>
        subject === '@bob@remote.example' ? { actorUri: 'https://remote.example/bob' } : null
    };
    const report = { unresolved: 0 };
    await expect(s.fediverseHandleActors(ctx, ['bob@remote.example', 'gone@remote.example'], report)).resolves.toEqual([
      'https://remote.example/bob'
    ]);
    expect(report.unresolved).toBe(0);
  });

  test('a failed lookup leaves the handle unknown, now and on the next read until it answers', async () => {
    const s = service();
    let up = false;
    const ctx = {
      call: async () => {
        if (!up) throw new Error('down');
        return { actorUri: 'https://remote.example/bob' };
      }
    };
    const first = { unresolved: 0 };
    await s.fediverseHandleActors(ctx, ['bob@remote.example'], first);
    expect(first.unresolved).toBe(1);
    const second = { unresolved: 0 };
    await s.fediverseHandleActors(ctx, ['bob@remote.example'], second);
    expect(second.unresolved).toBe(1);
  });
});
