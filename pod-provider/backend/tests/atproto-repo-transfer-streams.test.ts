jest.mock('node-fetch', () => jest.fn());
const fs: typeof import('fs') = require('fs');
const os: typeof import('os') = require('os');
const path: typeof import('path') = require('path');
const { PassThrough }: typeof import('stream') = require('stream');
const fetch: jest.Mock = require('node-fetch');
const {
  AtprotoRepoTransferService: serviceDefinition
}: typeof import('../services/core/atproto-repo-transfer.service.mts') = require('../services/core/atproto-repo-transfer.service.mts');

type Actions = typeof serviceDefinition.actions;
type RepoTransferServiceThis = ThisParameterType<Actions['fetchRepoCar']['handler']>;
type RepoTransferContext = Parameters<Actions['fetchRepoCar']['handler']>[0];
type ServiceMethod = (this: unknown, ...args: unknown[]) => unknown;
/** The parts of a fetch request these tests read. */
interface FetchInit {
  signal: AbortSignal;
  body: import('stream').Readable;
}

const DID = 'did:plc:abcdefghijklmnopqrstuvwx';
const TOKEN = 'a'.repeat(40);

function service(tempDir: string, settings: Partial<RepoTransferServiceThis['settings']> = {}) {
  const svc: Record<string, unknown> = {
    settings: {
      ...serviceDefinition.settings,
      tempDir,
      maxAttempts: 1,
      timeoutMs: 2_000,
      allowHttpLocalhost: true,
      ...settings
    }
  };
  for (const [name, fn] of Object.entries(serviceDefinition.methods) as [string, ServiceMethod][])
    svc[name] = fn.bind(svc);
  return svc as unknown as RepoTransferServiceThis;
}

function call(svc: RepoTransferServiceThis, action: keyof Actions, params: Record<string, unknown>): Promise<unknown> {
  const handler: (this: RepoTransferServiceThis, ctx: RepoTransferContext) => Promise<unknown> =
    serviceDefinition.actions[action].handler;
  // The actions read only ctx.params.
  return handler.call(svc, { params } as unknown as RepoTransferContext);
}

describe('atproto-repo-transfer: streams, files and timers', () => {
  let tempDir: string;
  beforeEach(() => {
    fetch.mockReset();
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'repo-transfer-test-'));
  });
  afterEach(() => {
    jest.useRealTimers();
    jest.restoreAllMocks();
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  test('fetchRepoCar over the size cap destroys the body and the file stream and removes the file', async () => {
    const svc = service(tempDir, { maxCarBytes: 10 });
    const body = new PassThrough();
    fetch.mockResolvedValue({ ok: true, status: 200, headers: { get: () => null }, body });
    const writers: import('fs').WriteStream[] = [];
    const createWriteStream = fs.createWriteStream;
    jest.spyOn(fs, 'createWriteStream').mockImplementation((...args) => {
      const writer = createWriteStream(...args);
      writers.push(writer);
      return writer;
    });

    const pending = call(svc, 'fetchRepoCar', { oldPdsUrl: 'https://pds.example', did: DID, accessToken: TOKEN });
    setImmediate(() => {
      body.write(Buffer.alloc(8));
      body.write(Buffer.alloc(8));
    });

    await expect(pending).rejects.toMatchObject({ code: 413, type: 'ATPROTO_MIGRATION_REPO_FETCH_FAILED' });
    expect(body.destroyed).toBe(true);
    expect(writers).toHaveLength(1);
    expect(writers[0]!.destroyed).toBe(true);
    expect(writers[0]!.closed).toBe(true);
    expect(fs.readdirSync(tempDir)).toEqual([]);
  });

  test('fetchRepoCar clears its abort timer when fetch itself fails', async () => {
    jest.useFakeTimers();
    const svc = service(tempDir);
    fetch.mockRejectedValue(Object.assign(new Error('bad certificate'), { code: 'CERT_HAS_EXPIRED' }));
    await expect(
      call(svc, 'fetchRepoCar', { oldPdsUrl: 'https://pds.example', did: DID, accessToken: TOKEN })
    ).rejects.toMatchObject({ code: 502 });
    expect(jest.getTimerCount()).toBe(0);
  });

  test('importRepoCar times out while it reads the response body', async () => {
    jest.useFakeTimers({ doNotFake: ['setImmediate', 'nextTick'] });
    const svc = service(tempDir, { timeoutMs: 2_000 });
    const spoolPath = path.join(tempDir, 'repo.car');
    fs.writeFileSync(spoolPath, 'car');
    let signal: AbortSignal | undefined;
    let bodyClosed: Promise<unknown> | undefined;
    fetch.mockImplementation(async (url: string, init: FetchInit) => {
      signal = init.signal;
      // Close the upload stream before the test removes its file.
      bodyClosed = new Promise(resolve => init.body.once('close', resolve));
      init.body.destroy();
      return {
        ok: true,
        status: 200,
        // A body that never arrives, until the request is aborted.
        text: () =>
          new Promise((resolve, reject) => {
            init.signal.addEventListener('abort', () =>
              reject(Object.assign(new Error('aborted'), { name: 'AbortError' }))
            );
          })
      };
    });
    const pending = call(svc, 'importRepoCar', {
      newPdsUrl: 'https://pds.example',
      did: DID,
      accessToken: TOKEN,
      spoolPath
    });
    const settled = pending.then(
      () => 'resolved',
      (error: unknown) => error
    );
    while (fetch.mock.calls.length === 0) await new Promise(resolve => setImmediate(resolve));
    await jest.advanceTimersByTimeAsync(2_000);
    expect(signal!.aborted).toBe(true);
    await expect(settled).resolves.toMatchObject({ code: 502, type: 'ATPROTO_MIGRATION_REPO_IMPORT_FAILED' });
    expect(jest.getTimerCount()).toBe(0);
    await bodyClosed;
  });

  test('verifyImportedRepo times out', async () => {
    jest.useFakeTimers();
    const svc = service(tempDir, { timeoutMs: 2_000 });
    let signal: AbortSignal | undefined;
    fetch.mockImplementation(
      (url: string, init: FetchInit) =>
        new Promise((resolve, reject) => {
          signal = init.signal;
          if (!signal) return reject(new Error('no timeout signal'));
          signal.addEventListener('abort', () => reject(Object.assign(new Error('aborted'), { name: 'AbortError' })));
        })
    );
    const pending = call(svc, 'verifyImportedRepo', { newPdsUrl: 'https://pds.example', did: DID, accessToken: TOKEN });
    const settled = pending.then(
      () => 'resolved',
      (error: unknown) => error
    );
    await jest.advanceTimersByTimeAsync(2_000);
    expect(signal && signal.aborted).toBe(true);
    await expect(settled).resolves.toMatchObject({ code: 504, type: 'ATPROTO_MIGRATION_VERIFICATION_FAILED' });
    expect(jest.getTimerCount()).toBe(0);
  });

  test('verifyImportedRepo still verifies, and clears its timer', async () => {
    jest.useFakeTimers();
    const svc = service(tempDir);
    fetch.mockResolvedValue({
      ok: true,
      status: 200,
      text: async () => JSON.stringify({ did: DID, handle: 'a.example' })
    });
    await expect(
      call(svc, 'verifyImportedRepo', { newPdsUrl: 'https://pds.example', did: DID, accessToken: TOKEN })
    ).resolves.toMatchObject({ verified: true, did: DID, handle: 'a.example' });
    expect(jest.getTimerCount()).toBe(0);
  });
});
