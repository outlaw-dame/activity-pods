'use strict';

// Moving an account's permissioned spaces in from its old PDS during an account migration (spaces step 4c,
// services/core/atproto-space-transfer.service.mts), against a fake old PDS and a fake new one.

const http = require('node:http');
const { AtprotoSpaceTransferService } = require('../services/core/atproto-space-transfer.service.mts');

const DID = 'did:plc:abcdefghijklmnopqrstuvwx';
const OTHER = 'did:plc:zyxwvutsrqponmlkjihgfedc';
const OWN = `at:space/${DID}/com.example.group/self`;
const EMPTY_OWN = `at:space/${DID}/com.example.group/quiet`;
const THEIRS = `at:space/${OTHER}/com.example.group/club`;
const SOURCE = 's'.repeat(40);
const TARGET = 't'.repeat(40);

function service() {
  const svc = { settings: { ...AtprotoSpaceTransferService.settings, maxAttempts: 2, baseDelayMs: 1, maxDelayMs: 2 } };
  for (const [name, fn] of Object.entries(AtprotoSpaceTransferService.methods)) svc[name] = fn.bind(svc);
  return params => AtprotoSpaceTransferService.actions.transferSpaces.handler.call(svc, { params });
}

function serve(handler) {
  const seen = [];
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const url = new URL(req.url, 'http://x');
    seen.push({
      method: req.method,
      path: url.pathname,
      query: Object.fromEntries(url.searchParams),
      auth: req.headers.authorization,
      type: req.headers['content-type'],
      body: Buffer.concat(chunks)
    });
    const answer = await handler(url, req);
    res.writeHead(answer.status ?? 200, { 'content-type': answer.type ?? 'application/json' });
    res.end(answer.body ?? '');
  });
  return new Promise(resolve =>
    server.listen(0, '127.0.0.1', () => resolve({ server, seen, url: `http://127.0.0.1:${server.address().port}` }))
  );
}

const json = (status, body) => ({ status, body: JSON.stringify(body) });
const star = text => ({ status: 200, type: 'application/vnd.dasl.star', body: Buffer.from(text) });

describe('moving an account’s spaces in', () => {
  let servers = [];
  afterEach(async () => {
    await Promise.all(servers.map(({ server }) => new Promise(resolve => server.close(resolve))));
    servers = [];
  });

  test('settings of the spaces it governs first, then its repo in every space, paging the list', async () => {
    const old = await serve(url => {
      if (url.pathname === '/xrpc/com.atproto.space.listSpaces') {
        return url.searchParams.get('cursor')
          ? json(200, { spaces: [{ space: THEIRS }] })
          : json(200, { spaces: [{ space: OWN }, { space: EMPTY_OWN }], cursor: 'next' });
      }
      if (url.pathname === '/xrpc/com.atproto.space.exportSpaceMeta')
        return star(`meta:${url.searchParams.get('space')}`);
      if (url.pathname === '/xrpc/com.atproto.space.getRepo') {
        if (url.searchParams.get('space') === EMPTY_OWN)
          return json(400, { error: 'RepoNotFound', message: 'no repo' });
        return star(`repo:${url.searchParams.get('space')}`);
      }
      return json(404, { error: 'NotFound' });
    });
    const target = await serve(() => json(200, {}));
    servers = [old, target];
    const summary = await service()({
      oldPdsUrl: old.url,
      newPdsUrl: target.url,
      did: DID,
      sourceAccessToken: SOURCE,
      targetAccessToken: TARGET
    });
    expect(summary).toEqual({ supported: true, spaceCount: 3, governedCount: 2, repoCount: 2, blobCount: 0 });
    expect(old.seen.every(request => request.auth === `Bearer ${SOURCE}`)).toBe(true);
    expect(
      target.seen.every(request => request.auth === `Bearer ${TARGET}` && request.type === 'application/vnd.dasl.star')
    ).toBe(true);
    expect(target.seen.map(request => [request.path, request.body.toString()])).toEqual([
      ['/xrpc/com.atproto.space.importSpaceMeta', `meta:${OWN}`],
      ['/xrpc/com.atproto.space.importSpaceMeta', `meta:${EMPTY_OWN}`],
      ['/xrpc/com.atproto.space.importRepo', `repo:${OWN}`],
      ['/xrpc/com.atproto.space.importRepo', `repo:${THEIRS}`]
    ]);
    // Settings are asked for only for the spaces the account governs.
    expect(old.seen.filter(r => r.path.endsWith('exportSpaceMeta')).map(r => r.query.space)).toEqual([OWN, EMPTY_OWN]);
    expect(old.seen.filter(r => r.path.endsWith('getRepo')).every(r => r.query.repo === DID)).toBe(true);
  });

  test('an old PDS without spaces has none to move', async () => {
    const old = await serve(() => json(400, { error: 'MethodNotImplemented', message: 'Method Not Implemented' }));
    const target = await serve(() => json(200, {}));
    servers = [old, target];
    expect(
      await service()({
        oldPdsUrl: old.url,
        newPdsUrl: target.url,
        did: DID,
        sourceAccessToken: SOURCE,
        targetAccessToken: TARGET
      })
    ).toEqual({ supported: false, spaceCount: 0, governedCount: 0, repoCount: 0 });
    expect(target.seen).toEqual([]);
  });

  test('a refused import stops the move, and a malformed listing is refused', async () => {
    const old = await serve(url =>
      url.pathname.endsWith('listSpaces') ? json(200, { spaces: [{ space: THEIRS }] }) : star('repo')
    );
    const target = await serve(() => json(400, { error: 'InvalidRepoFile', message: 'bad' }));
    servers = [old, target];
    await expect(
      service()({
        oldPdsUrl: old.url,
        newPdsUrl: target.url,
        did: DID,
        sourceAccessToken: SOURCE,
        targetAccessToken: TARGET
      })
    ).rejects.toMatchObject({ type: 'ATPROTO_MIGRATION_SPACE_TRANSFER_FAILED' });

    const odd = await serve(() => json(200, { spaces: [{ space: 'https://evil.example/x' }] }));
    servers.push(odd);
    await expect(
      service()({
        oldPdsUrl: odd.url,
        newPdsUrl: target.url,
        did: DID,
        sourceAccessToken: SOURCE,
        targetAccessToken: TARGET
      })
    ).rejects.toMatchObject({ type: 'ATPROTO_MIGRATION_SPACE_TRANSFER_FAILED' });
  });

  test('copies the blobs each space repo references, after its import, paging the list', async () => {
    const CID_A = 'bafkrei' + 'a'.repeat(52);
    const CID_B = 'bafkrei' + 'b'.repeat(52);
    const old = await serve(url => {
      if (url.pathname === '/xrpc/com.atproto.space.listSpaces') return json(200, { spaces: [{ space: THEIRS }] });
      if (url.pathname === '/xrpc/com.atproto.space.getRepo') return star('repo');
      if (url.pathname === '/xrpc/com.atproto.space.listBlobs') {
        return url.searchParams.get('cursor')
          ? json(200, { cids: [CID_B] })
          : json(200, { cids: [CID_A], cursor: CID_A });
      }
      if (url.pathname === '/xrpc/com.atproto.space.getBlob') {
        return { status: 200, type: 'image/png', body: Buffer.from(`bytes:${url.searchParams.get('cid')}`) };
      }
      return json(404, { error: 'NotFound' });
    });
    const target = await serve(() => json(200, {}));
    servers = [old, target];
    const summary = await service()({
      oldPdsUrl: old.url,
      newPdsUrl: target.url,
      did: DID,
      sourceAccessToken: SOURCE,
      targetAccessToken: TARGET
    });
    expect(summary).toMatchObject({ repoCount: 1, blobCount: 2 });
    expect(target.seen.map(request => request.path)).toEqual([
      '/xrpc/com.atproto.space.importRepo',
      '/xrpc/com.atproto.repo.uploadBlob',
      '/xrpc/com.atproto.repo.uploadBlob'
    ]);
    expect(target.seen[1]).toMatchObject({ type: 'image/png' });
    expect(target.seen[1].body.toString()).toBe(`bytes:${CID_A}`);
    expect(old.seen.find(r => r.path === '/xrpc/com.atproto.space.getBlob').query).toEqual({
      space: THEIRS,
      repo: DID,
      cid: CID_A
    });
  });
});
