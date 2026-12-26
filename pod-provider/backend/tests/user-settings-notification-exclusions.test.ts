// Push waits whenever a muted or blocked account isn't known yet; the Activity list doesn't.
import type { UserSettingsApiService as UserSettingsApiServiceSchema } from '../services/dashboard/user-settings-api.service.mts';

const UserSettingsApiService = require('../services/dashboard/user-settings-api.service.mts').default;

const { methods } = UserSettingsApiService;

type UserSettingsApiMethods = (typeof UserSettingsApiServiceSchema)['methods'];
/** The service's methods bound to a bare object holding the handle cache, as the test calls them. */
type BoundService = { [K in keyof UserSettingsApiMethods]: OmitThisParameter<UserSettingsApiMethods[K]> } & {
  _fediverseHandleActors: Map<string, unknown>;
};

const service = (): BoundService => {
  const s: Record<string, unknown> = { _fediverseHandleActors: new Map() };
  for (const name of Object.keys(methods)) s[name] = methods[name].bind(s);
  return s as unknown as BoundService;
};
/** The method only calls ctx.call, so the fakes below carry nothing else. */
type HandleCaller = Parameters<BoundService['fediverseHandleActors']>[0];

describe('fediverse handles in mutes and blocks, for push', () => {
  test('a found account and a handle that names no account both count as done', async () => {
    const s = service();
    const ctx = {
      call: async (_action: string, { subject }: { subject: string }) =>
        subject === '@bob@remote.example' ? { actorUri: 'https://remote.example/bob' } : null
    } as unknown as HandleCaller;
    const report = { unresolved: 0 };
    await expect(s.fediverseHandleActors(ctx, ['bob@remote.example', 'gone@remote.example'], report)).resolves.toEqual([
      'https://remote.example/bob'
    ]);
    expect(report.unresolved).toBe(0);
  });

  test('a failed lookup leaves the handle unknown, now and on the next read until it answers', async () => {
    const s = service();
    // eslint-disable-next-line prefer-const -- the double's switch for the lookup coming back; it stays down here
    let up = false;
    const ctx = {
      call: async () => {
        if (!up) throw new Error('down');
        return { actorUri: 'https://remote.example/bob' };
      }
    } as unknown as HandleCaller;
    const first = { unresolved: 0 };
    await s.fediverseHandleActors(ctx, ['bob@remote.example'], first);
    expect(first.unresolved).toBe(1);
    const second = { unresolved: 0 };
    await s.fediverseHandleActors(ctx, ['bob@remote.example'], second);
    expect(second.unresolved).toBe(1);
  });
});
