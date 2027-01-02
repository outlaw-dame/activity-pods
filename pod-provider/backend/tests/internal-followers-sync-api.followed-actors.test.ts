const { InternalFollowersSyncApiService } = require('../services/internal-followers-sync-api.service.mts');

const answerTo = async (params: Record<string, unknown>, reply: () => Promise<unknown>) => {
  const ctx = { params, meta: {} as { $statusCode?: number }, call: jest.fn(reply) };
  const body = await InternalFollowersSyncApiService.actions.getFollowedActors.handler.call(
    { logger: { warn: jest.fn() } },
    ctx
  );
  return { status: ctx.meta.$statusCode, body, call: ctx.call };
};

describe('GET /api/internal/followers-sync/followed-actors', () => {
  const page = { origin: 'https://pods.example', actors: ['https://a.example/1'], next: null };

  test('hands on a page of the follow index', async () => {
    const first = await answerTo({}, async () => page);
    expect([first.status, first.body]).toEqual([200, page]);
    expect(first.call).toHaveBeenCalledWith('local-follow-index.followedActors', {});
    const next = await answerTo({ after: 'https://a.example/1' }, async () => page);
    expect(next.call).toHaveBeenCalledWith('local-follow-index.followedActors', { after: 'https://a.example/1' });
  });

  test('never turns a failure into an empty list', async () => {
    const failed = await answerTo({}, async () => {
      throw Object.assign(new Error('not built'), { code: 503 });
    });
    expect([failed.status, failed.body]).toEqual([503, expect.objectContaining({ error: 'unavailable' })]);
    const invalid = await answerTo({ after: 'urn:x' }, async () => {
      throw Object.assign(new Error('bad'), { code: 400 });
    });
    expect(invalid.status).toBe(400);
  });
});
