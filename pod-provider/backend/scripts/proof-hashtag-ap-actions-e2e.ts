const assert: typeof import('node:assert') = require('assert');
const { ServiceBroker } = require('moleculer');
const { HashtagNormalizationMiddleware } = require('../middlewares/hashtag-normalization.mts');

interface HashtagTag {
  type?: string;
  name?: string;
  href?: string;
}

// The activity each stand-in collection received.
interface CapturedActivity {
  object?: { tag?: HashtagTag[] };
}

async function run() {
  const broker = new ServiceBroker({
    logger: false,
    middlewares: [HashtagNormalizationMiddleware()]
  });

  // Set by the handlers below; `as` keeps TypeScript from treating them as always null.
  let outboxCaptured = null as CapturedActivity | null;
  let inboxCaptured = null as CapturedActivity | null;

  broker.createService({
    name: 'activitypub.outbox',
    actions: {
      post: {
        async handler(ctx: { params: CapturedActivity }) {
          outboxCaptured = ctx.params;
          return ctx.params;
        }
      }
    }
  });

  broker.createService({
    name: 'activitypub.inbox',
    actions: {
      post: {
        async handler(ctx: { params: CapturedActivity }) {
          inboxCaptured = ctx.params;
          return ctx.params;
        }
      }
    }
  });

  await broker.start();

  try {
    await broker.call('activitypub.outbox.post', {
      collectionUri: 'http://localhost:3000/alice/outbox',
      type: 'Create',
      actor: 'http://localhost:3000/alice',
      object: {
        type: 'Note',
        id: 'http://localhost:3000/alice/notes/1',
        content: 'Hello #World from #ActivityPods and #Bad-Tag',
        tag: [
          { type: 'Mention', href: 'https://remote.example/users/bob' },
          { type: 'Hashtag', name: '#MiXeD_Case' },
          { type: 'Hashtag', name: '#bad-tag' }
        ]
      }
    });

    assert.ok(outboxCaptured, 'outbox action should be called');
    assert.ok(outboxCaptured.object, 'outbox payload should contain object');
    assert.ok(Array.isArray(outboxCaptured.object.tag), 'outbox object.tag should be an array');

    const outboxTags = outboxCaptured.object.tag;
    assert.ok(
      outboxTags.some((t: HashtagTag) => t.type === 'Mention'),
      'outbox should preserve mention tags'
    );
    assert.ok(
      outboxTags.some((t: HashtagTag) => t.type === 'Hashtag' && t.name === '#world'),
      'outbox should include #world'
    );
    assert.ok(
      outboxTags.some((t: HashtagTag) => t.type === 'Hashtag' && t.name === '#activitypods'),
      'outbox should include #activitypods'
    );
    assert.ok(
      outboxTags.some((t: HashtagTag) => t.type === 'Hashtag' && t.name === '#mixed_case'),
      'outbox should normalize mixed-case hashtag tag object'
    );
    assert.ok(
      !outboxTags.some((t: HashtagTag) => t.type === 'Hashtag' && t.name === '#bad-tag'),
      'outbox should remove invalid hashtag punctuation form'
    );

    await broker.call('activitypub.inbox.post', {
      collectionUri: 'http://localhost:3000/alice/inbox',
      type: 'Create',
      actor: 'https://remote.example/users/charlie',
      object: {
        type: 'Note',
        id: 'https://remote.example/notes/abc',
        content: 'Inbound #Remote_Tag update'
      }
    });

    assert.ok(inboxCaptured, 'inbox action should be called');
    assert.ok(inboxCaptured.object, 'inbox payload should contain object');
    assert.ok(Array.isArray(inboxCaptured.object.tag), 'inbox object.tag should be an array');
    assert.ok(
      inboxCaptured.object.tag.some((t: HashtagTag) => t.type === 'Hashtag' && t.name === '#remote_tag'),
      'inbox should include normalized hashtag from inbound content'
    );

    console.log('hashtag_ap_actions_e2e_proof_ok');
  } finally {
    await broker.stop();
  }
}

run().catch(error => {
  console.error('hashtag_ap_actions_e2e_proof_failed', error);
  process.exit(1);
});
