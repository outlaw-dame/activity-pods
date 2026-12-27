const { ShareLocalObjectsMiddleware, isLocalShareTarget } = require('../middlewares/share-local-objects.mts');

const BASE = 'https://pod.example/';

describe('ShareLocalObjectsMiddleware', () => {
  const run = async (actionName: string, params: Record<string, unknown>, options = {}) => {
    const next = jest.fn(async () => 'done');
    const wrapped = ShareLocalObjectsMiddleware({ baseUrl: BASE, enabled: true, ...options }).localAction(next, {
      name: actionName
    });
    const result = await wrapped({ params });
    return { next, result };
  };

  it('adds a share to a post on this provider', async () => {
    const { next, result } = await run('activitypub.share.addShare', {
      objectUri: 'https://pod.example/alice/data/1',
      announce: { id: 'https://remote.example/announce/1' }
    });
    expect(next).toHaveBeenCalledTimes(1);
    expect(result).toBe('done');
  });

  it("skips a group's Announce of a whole embedded activity (FEP-1b12)", async () => {
    const { next, result } = await run('activitypub.share.addShare', {
      objectUri: { type: 'Create', id: 'https://lemmy.example/activities/create/1', object: { type: 'Page' } },
      announce: { id: 'https://lemmy.example/activities/announce/1' }
    });
    expect(next).not.toHaveBeenCalled();
    expect(result).toBeNull();
  });

  it("skips a boost of another server's post: its shares are counted there", async () => {
    const { next } = await run('activitypub.share.addShare', {
      objectUri: 'https://remote.example/notes/1',
      announce: { id: 'https://other.example/announce/1' }
    });
    expect(next).not.toHaveBeenCalled();
  });

  it('skips removing a share from an object that is not a local address', async () => {
    const { next } = await run('activitypub.share.removeShare', { objectUri: undefined, announce: { id: 'x' } });
    expect(next).not.toHaveBeenCalled();
  });

  it('leaves other actions alone', async () => {
    const { next } = await run('activitypub.outbox.post', { objectUri: { type: 'Create' } });
    expect(next).toHaveBeenCalledTimes(1);
  });

  it('passes everything through when switched off', async () => {
    const { next } = await run(
      'activitypub.share.addShare',
      { objectUri: 'https://remote.example/notes/1' },
      { enabled: false }
    );
    expect(next).toHaveBeenCalledTimes(1);
  });

  it('compares origins, not prefixes', () => {
    expect(isLocalShareTarget('https://pod.example.evil.test/x', BASE)).toBe(false);
    expect(isLocalShareTarget('https://pod.example/x', BASE)).toBe(true);
    expect(isLocalShareTarget('not a url', BASE)).toBe(false);
    expect(isLocalShareTarget('https://pod.example/x', undefined)).toBe(false);
  });
});
