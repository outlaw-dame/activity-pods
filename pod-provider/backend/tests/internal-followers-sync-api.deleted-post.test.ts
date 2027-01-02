const { InternalFollowersSyncApiService } = require('../services/internal-followers-sync-api.service.mts');
const { SHARED_DATASET, deleteBodiesUpdate } = require('../middlewares/shared-remote-store.mts');

const post = async (params: Record<string, unknown>, reply: () => Promise<unknown> = async () => undefined) => {
  const ctx = { params, meta: {} as { $statusCode?: number }, call: jest.fn(reply) };
  await InternalFollowersSyncApiService.actions.deletedPost.handler.call({ logger: { warn: jest.fn() } }, ctx);
  return { status: ctx.meta.$statusCode, call: ctx.call };
};

describe('POST /api/internal/followers-sync/deleted-post', () => {
  const actor = 'https://a.example/users/1';

  test("removes the shared copy on the word of the post's own server only", async () => {
    const object = 'https://a.example/notes/1';
    const done = await post({ actor, object });
    expect(done.status).toBe(200);
    expect(done.call).toHaveBeenCalledWith('triplestore.update', {
      query: deleteBodiesUpdate(object),
      webId: 'system',
      dataset: SHARED_DATASET
    });
    expect((await post({ actor, object: 'https://b.example/notes/1' })).call).not.toHaveBeenCalled();
  });

  test('says when it could not', async () => {
    expect((await post({ actor })).status).toBe(400);
    const failed = await post({ actor, object: 'https://a.example/notes/2' }, async () => {
      throw new Error('down');
    });
    expect(failed.status).toBe(503);
  });
});
