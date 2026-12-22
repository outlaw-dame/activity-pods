/**
 * Run with: node --test app-framework/react/tests/dm.test.ts
 *
 * Two-way encrypted DMs between devices of different actors, through the activities each device would post and
 * read, with the checks that stop one member speaking as another.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { MlsClient, MlsMembersChangedError } from '../src/dm/client.ts';
import { MemoryMlsStore } from '../src/dm/store.ts';
import { fetchKeyPackages } from '../src/dm/keyPackages.ts';
import { fromApObject, toApObject, AS_PUBLIC } from '../src/dm/codec.ts';
import { encodePlaintext, decodePlaintext, mlsMessageCreate } from '../src/dm/activities.ts';
import { BskyChatClient, BskyChatMembersError } from '../src/dm/atprotoChat.ts';
import { fromBskyConvos, fromMlsGroups, mergeConversations } from '../src/dm/conversations.ts';

const ALICE = 'https://alice.example/users/alice';
const BOB = 'https://bob.example/users/bob';
const CAROL = 'https://carol.example/users/carol';

let counter = 0;
/** What the Pod does on Create: gives the activity and its object an id. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function posted(activity: Record<string, unknown>): Record<string, any> {
  counter += 1;
  const origin = new URL(activity.actor as string).origin;
  return {
    ...activity,
    id: `${origin}/activities/${counter}`,
    object: { ...(activity.object as object), id: `${origin}/objects/${counter}` }
  };
}

async function device(actor: string) {
  return MlsClient.create({ actor, store: new MemoryMlsStore(), generator: { name: 'test' } });
}

/** A device publishes one KeyPackage and returns it as the Pod lists it. */
async function publish(client: MlsClient) {
  const [{ ref, activity }] = await client.createKeyPackages(1);
  const created = posted(activity);
  await client.keyPackagePublished(ref, (created.object as { id: string }).id);
  return created.object as Record<string, unknown>;
}

test('Alice starts a conversation with both of Bob’s devices, and messages go both ways', async () => {
  const alice = await device(ALICE);
  const bob1 = await device(BOB);
  const bob2 = await device(BOB);
  const bobKeyPackages = [await publish(bob1), await publish(bob2)];

  const started = await alice.startConversation([{ actor: BOB, keyPackages: bobKeyPackages }]);
  const welcome = posted(started.activities[0]);
  assert.deepEqual(welcome.to, [BOB]);
  assert.equal((welcome.object as { conversation: string }).conversation, started.conversation);
  assert.deepEqual((welcome.object as { type: string[] }).type, ['Object', 'Welcome']);

  for (const bob of [bob1, bob2]) {
    const joined = await bob.receive(welcome);
    assert.equal(joined.kind, 'joined');
    if (joined.kind !== 'joined') return;
    assert.equal(joined.conversation, started.conversation);
    assert.deepEqual(joined.members, [ALICE, BOB]);
    // the used KeyPackage is withdrawn and replaced
    assert.deepEqual(
      joined.followUp.map(a => a.type),
      ['Delete', 'Create']
    );
  }

  const hello = posted(
    await alice.send(started.conversation, { type: 'Note', content: 'Hello Bob' }, { expectedMembers: [BOB] })
  );
  assert.deepEqual(hello.to, [BOB]);
  for (const bob of [bob1, bob2]) {
    const got = await bob.receive(hello);
    assert.equal(got.kind, 'message');
    if (got.kind !== 'message') return;
    assert.equal(got.sender, ALICE);
    assert.equal(got.activity.content, 'Hello Bob');
    assert.equal(got.activity.attributedTo, ALICE);
    assert.match(got.activity.id as string, /^urn:uuid:/);
  }
  // Alice reads her own message back from her messages collection
  assert.deepEqual(await alice.receive(hello), { kind: 'ignored', reason: 'sent by this device' });

  const reply = posted(
    await bob1.send(started.conversation, { type: 'Note', content: 'Hi Alice' }, { expectedMembers: [ALICE] })
  );
  assert.deepEqual(reply.to, [ALICE]);
  const gotReply = await alice.receive(reply);
  assert.equal(gotReply.kind === 'message' && gotReply.activity.content, 'Hi Alice');
  // Bob's other device reads what Bob sent from his first device
  const onBob2 = await bob2.receive(reply);
  assert.equal(onBob2.kind === 'message' && onBob2.sender, BOB);
  assert.deepEqual(await bob1.receive(reply), { kind: 'ignored', reason: 'sent by this device' });

  // applying the same activity twice does nothing
  assert.deepEqual(await alice.receive(reply), { kind: 'ignored', reason: 'already applied' });
});

test('one member cannot pass a message off as another member’s', async () => {
  const alice = await device(ALICE);
  const bob = await device(BOB);
  const carol = await device(CAROL);
  const started = await alice.startConversation([
    { actor: BOB, keyPackages: [await publish(bob)] },
    { actor: CAROL, keyPackages: [await publish(carol)] }
  ]);
  const welcome = posted(started.activities[0]);
  assert.deepEqual([...(welcome.to as string[])].sort(), [BOB, CAROL]);
  await bob.receive(welcome);
  await carol.receive(welcome);

  const fromCarol = await carol.send(
    started.conversation,
    { type: 'Note', content: 'I am Bob' },
    { expectedMembers: [ALICE, BOB] }
  );
  const forged = posted({ ...fromCarol, actor: BOB, object: { ...(fromCarol.object as object), attributedTo: BOB } });
  assert.deepEqual(await alice.receive(forged), { kind: 'rejected', reason: 'MLS sender is not the activity actor' });

  // the plaintext cannot name another actor either
  assert.throws(() => encodePlaintext(CAROL, { type: 'Note', attributedTo: BOB, content: 'x' }), /not the sender/);
  const bytes = new TextEncoder().encode(JSON.stringify({ type: 'Note', attributedTo: BOB, content: 'x' }));
  assert.throws(() => decodePlaintext(CAROL, bytes), /not the sender/);
  assert.throws(() => encodePlaintext(CAROL, { type: 'Note', id: 'https://carol.example/n/1' }), /web URL/);
});

test('a KeyPackage whose MLS identity is not the actor it is listed under is not used', async () => {
  const alice = await device(ALICE);
  const carol = await device(CAROL);
  const carolsKeyPackage = await publish(carol);
  await assert.rejects(
    alice.startConversation([{ actor: BOB, keyPackages: [{ ...carolsKeyPackage, attributedTo: undefined }] }]),
    /has no usable KeyPackage/
  );
});

test('adding Carol to a conversation updates Bob and lets Carol read new messages', async () => {
  const alice = await device(ALICE);
  const bob = await device(BOB);
  const carol = await device(CAROL);
  const started = await alice.startConversation([{ actor: BOB, keyPackages: [await publish(bob)] }]);
  await bob.receive(posted(started.activities[0]));

  const [commit, welcome] = (
    await alice.addMembers(started.conversation, [{ actor: CAROL, keyPackages: [await publish(carol)] }])
  ).map(posted);
  assert.deepEqual(commit.to, [BOB]);
  assert.deepEqual([...(welcome.to as string[])].sort(), [BOB, CAROL]);
  const updated = await bob.receive(commit);
  assert.equal(updated.kind, 'updated');
  if (updated.kind !== 'updated') return;
  assert.deepEqual(updated.members, [ALICE, BOB, CAROL]);
  // Bob is told who brought whom in
  assert.equal(updated.sender, ALICE);
  assert.deepEqual(updated.added, [CAROL]);
  assert.deepEqual(updated.left, []);
  // and cannot send to the conversation as he last saw it: Carol would get it without his knowing
  await assert.rejects(
    bob.send(started.conversation, { type: 'Note', content: 'just us' }, { expectedMembers: [ALICE] }),
    (err: unknown) => err instanceof MlsMembersChangedError && err.added.join() === CAROL && err.left.length === 0
  );
  assert.equal((await carol.receive(welcome)).kind, 'joined');
  assert.deepEqual(await bob.receive(welcome), { kind: 'ignored', reason: 'Welcome is for another device' });

  const note = posted(
    await alice.send(
      started.conversation,
      { type: 'Note', content: 'Welcome Carol' },
      {
        expectedMembers: [BOB, CAROL]
      }
    )
  );
  for (const reader of [bob, carol]) {
    const got = await reader.receive(note);
    assert.equal(got.kind === 'message' && got.activity.content, 'Welcome Carol');
  }
});

test('MLS objects must be what their type says, and messages are never public', async () => {
  const alice = await device(ALICE);
  const bob = await device(BOB);
  const kp = await publish(bob);
  assert.equal(fromApObject(kp, 'KeyPackage').wireformat, 'mls_key_package');
  assert.throws(() => fromApObject({ ...kp, type: ['Object', 'PrivateMessage'] }), /not PrivateMessage/);
  // three zero bytes after the KeyPackage (appending text to the base64 breaks it when the content ends in padding)
  const withTrailing = Buffer.concat([Buffer.from(kp.content as string, 'base64'), Buffer.alloc(3)]).toString('base64');
  assert.throws(() => fromApObject({ ...kp, content: withTrailing }), /trailing bytes|not an MLS message/);
  assert.throws(() => fromApObject({ ...kp, mediaType: 'text/plain' }), /mediaType/);
  const message = fromApObject(kp, 'KeyPackage');
  assert.throws(() => mlsMessageCreate(ALICE, message, [AS_PUBLIC]), /never public/);
  assert.throws(() => mlsMessageCreate(ALICE, message, [`${ALICE}/followers`.replace('https', 'http')]), /https/);
  assert.deepEqual((toApObject(message) as { type: string[] }).type, ['Object', 'KeyPackage']);
  assert.ok(alice);
});

test('fetchKeyPackages stays on the actor’s origin', async () => {
  const bob = await device(BOB);
  const good = { ...(await publish(bob)), id: 'https://bob.example/kp/1' };
  const docs: Record<string, unknown> = {
    [BOB]: { id: BOB, type: 'Person', keyPackages: 'https://bob.example/users/bob/keyPackages' },
    'https://bob.example/users/bob/keyPackages': {
      id: 'https://bob.example/users/bob/keyPackages',
      type: 'OrderedCollection',
      first: {
        type: 'OrderedCollectionPage',
        orderedItems: [
          good,
          'https://evil.example/kp/2',
          { ...good, id: 'https://bob.example/kp/3', attributedTo: CAROL }
        ],
        next: 'https://bob.example/users/bob/keyPackages?cursor=x'
      }
    },
    'https://bob.example/users/bob/keyPackages?cursor=x': {
      type: 'OrderedCollectionPage',
      orderedItems: ['https://bob.example/kp/4']
    },
    'https://bob.example/kp/4': { ...good, id: 'https://bob.example/kp/4' }
  };
  const fetched: string[] = [];
  const result = await fetchKeyPackages(BOB, {
    fetchJson: async uri => {
      fetched.push(uri);
      return docs[uri] ?? null;
    }
  });
  assert.deepEqual(
    result.map(k => k.id),
    ['https://bob.example/kp/1', 'https://bob.example/kp/4']
  );
  assert.ok(!fetched.some(u => u.startsWith('https://evil.example')));
});

test('Bluesky chat calls go to the PDS with the chat service named', async () => {
  const calls: { url: string; init: RequestInit }[] = [];
  const chat = new BskyChatClient({
    service: 'https://pds.example',
    did: ME,
    fetchImpl: (async (url: string, init: RequestInit) => {
      calls.push({ url, init });
      if (url.includes('sendMessage')) return new Response(JSON.stringify({ message: 'blocked' }), { status: 400 });
      if (url.includes('getConvo?')) return Response.json({ convo: convo('c1', [ME, BOBDID]) });
      return new Response(JSON.stringify({ convos: [] }), { status: 200 });
    }) as typeof fetch
  });
  assert.deepEqual(await chat.listConvos({ limit: 500 }), { convos: [] });
  assert.equal(calls[0].url, 'https://pds.example/xrpc/chat.bsky.convo.listConvos?limit=100');
  assert.equal((calls[0].init.headers as Record<string, string>)['atproto-proxy'], 'did:web:api.bsky.chat#bsky_chat');
  await assert.rejects(chat.sendMessage('c1', 'hi', { expectedMembers: [BOBDID] }), /blocked/);
  assert.equal(calls[2].init.method, 'POST');
  assert.deepEqual(JSON.parse(calls[2].init.body as string), { convoId: 'c1', message: { text: 'hi' } });
  await assert.rejects(chat.sendMessage('c1', '   ', { expectedMembers: [BOBDID] }), /1 to 1000/);
});

const ME = 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa';
const BOBDID = 'did:plc:bbbbbbbbbbbbbbbbbbbbbbbb';
const MALLORY = 'did:plc:mmmmmmmmmmmmmmmmmmmmmmmm';
function convo(id: string, dids: string[]) {
  return { id, rev: '1', muted: false, unreadCount: 0, members: dids.map(did => ({ did })) };
}

test('a Bluesky DM reaches only the people the sender named and was shown', async () => {
  const sent: string[] = [];
  let members = [ME, BOBDID];
  const chat = new BskyChatClient({
    service: 'https://pds.example',
    did: ME,
    fetchImpl: (async (url: string) => {
      if (url.includes('sendMessage')) {
        sent.push(url);
        return Response.json({ id: 'm1' });
      }
      return Response.json({ convo: convo('c1', members) });
    }) as typeof fetch
  });
  // handles are refused: they can be re-pointed or look like someone else's
  await assert.rejects(chat.getConvoForMembers(['bob.bsky.social']), /DIDs, not handles/);
  await assert.rejects(chat.getConvoForMembers(['did:plc:short']), /DIDs, not handles/);
  assert.equal((await chat.getConvoForMembers([BOBDID])).convo.id, 'c1');

  // the chat service answering with someone else in the conversation is refused
  members = [ME, BOBDID, MALLORY];
  await assert.rejects(chat.getConvoForMembers([BOBDID]), BskyChatMembersError);
  await assert.rejects(chat.sendMessage('c1', 'hi', { expectedMembers: [BOBDID] }), BskyChatMembersError);
  members = [ME, MALLORY];
  await assert.rejects(chat.getConvoForMembers([BOBDID]), BskyChatMembersError);
  assert.equal(sent.length, 0);

  // sending needs the people the sender was shown
  members = [ME, BOBDID];
  // @ts-expect-error expectedMembers is required
  await assert.rejects(chat.sendMessage('c1', 'hi'), /expectedMembers/);
  await chat.sendMessage('c1', 'hi @mallory.bsky.social', { expectedMembers: [BOBDID] });
  assert.equal(sent.length, 1);
  assert.throws(
    () => new BskyChatClient({ service: 'https://pds.example', did: 'alice.bsky.social', fetchImpl: fetch }),
    /DID/
  );
});

test('a mention or addressing inside an encrypted DM never adds anyone', async () => {
  const alice = await device(ALICE);
  const bob = await device(BOB);
  const started = await alice.startConversation([{ actor: BOB, keyPackages: [await publish(bob)] }]);
  await bob.receive(posted(started.activities[0]));

  const note = posted(
    await alice.send(
      started.conversation,
      {
        type: 'Note',
        content: 'Hi Bob, did @carol see this?',
        to: [CAROL],
        cc: [CAROL, AS_PUBLIC],
        bcc: [CAROL],
        tag: [{ type: 'Mention', href: CAROL, name: '@carol' }]
      },
      { expectedMembers: [BOB] }
    )
  );
  assert.deepEqual(note.to, [BOB]);
  assert.deepEqual((note.object as { to: string[] }).to, [BOB]);
  for (const key of ['cc', 'bto', 'bcc', 'audience']) {
    assert.equal(note[key], undefined);
    assert.equal((note.object as Record<string, unknown>)[key], undefined);
  }
  const got = await bob.receive(note);
  assert.equal(got.kind, 'message');
  if (got.kind !== 'message') return;
  for (const key of ['to', 'cc', 'bto', 'bcc', 'audience']) assert.equal(got.activity[key], undefined);
  // the mention stays for display, and reached no one
  assert.deepEqual(got.activity.tag, [{ type: 'Mention', href: CAROL, name: '@carol' }]);

  // a sender naming people who are not in the conversation sends nothing
  await assert.rejects(
    alice.send(started.conversation, { type: 'Note', content: 'x' }, { expectedMembers: [BOB, CAROL] }),
    (err: unknown) => err instanceof MlsMembersChangedError && err.left.join() === CAROL
  );
  // @ts-expect-error expectedMembers is required
  await assert.rejects(alice.send(started.conversation, { type: 'Note', content: 'x' }), /expectedMembers/);

  // addressing a sender put in the plaintext is dropped on reading too
  const bytes = new TextEncoder().encode(JSON.stringify({ type: 'Note', content: 'x', to: [CAROL], cc: [AS_PUBLIC] }));
  const read = decodePlaintext(ALICE, bytes);
  assert.equal(read.to, undefined);
  assert.equal(read.cc, undefined);
});

test('both networks share one conversation list, newest first', () => {
  const ap = fromMlsGroups([
    {
      groupId: 'g',
      conversation: 'urn:mls:group:g',
      state: new Uint8Array(),
      members: [ALICE, BOB],
      createdAt: 0,
      lastActivityAt: Date.parse('2026-12-18T10:00:00Z')
    }
  ]);
  const at = fromBskyConvos([
    {
      id: 'c1',
      rev: '1',
      members: [{ did: 'did:plc:a' }],
      muted: false,
      unreadCount: 2,
      lastMessage: { id: 'm', rev: '1', sender: { did: 'did:plc:a' }, sentAt: '2026-12-18T11:00:00Z', text: 'x' }
    },
    { id: 'c2', rev: '1', members: [{ did: 'did:plc:b' }], muted: false, unreadCount: 0 }
  ]);
  assert.deepEqual(
    mergeConversations(ap, at).map(c => `${c.protocol}:${c.id}`),
    ['atproto:c1', 'activitypub:urn:mls:group:g', 'atproto:c2']
  );
});
