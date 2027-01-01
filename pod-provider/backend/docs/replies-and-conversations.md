# Replies and conversation collections: what we adopt (Dec 17, 2026)

Short write-up for the reply-thread fix and write cut 1 (collections made on first use).
Principles kept: pull from the origin, ActivityPub and ATProto both first class, Pods portable.

## What the sources say

- **ActivityPub core:** `replies` is a Collection on the object. The spec doesn't say who fills it.
  The W3C Primer (Replies) says the parent's server fills it, gives it the same audience as the
  parent, and lists only what each reader may see.
- **FEP-7458 (draft, replies collection):** the object's owner manages `replies` and adds a reply
  explicitly (an `Add` to the reply's author). Consumers check that a reply is in the parent's
  `replies`. A post with no `replies` collection is read as "replies closed".
- **FEP-7888 (context):** a post's `context` should resolve to a collection whose `attributedTo` is
  the conversation's owner. Participants send their activity to the owner, and the owner adds it.
  Replies should copy the parent's `context`.
- **FEP-f228 (backfilling):** the `context` collection is an OrderedCollection in chronological
  order, and it MUST hold at least the top-level post. `contextHistory` (with `history` on the
  posts collection) points to the activities. Consumers try `contextHistory`, then `context`, then
  a `replies` crawl. NodeBB, Discourse, WordPress, Iceshrimp.NET, Mitra and Streams use it.
  Mastodon crawls `replies` (on by default in 4.5). Lemmy uses FEP-1b12 groups; PieFed is interested.
- **FEP-171b (conversation containers):** the owner wraps every approved activity in an `Add` and
  delivers it to the audience. It needs FEP-fe34/8b32 integrity proofs. Streams and Hubzilla use it.
- **FEP-400e (final, publicly appendable collections):** a `Create` whose object carries a
  `target`. The owner's server checks it, stores it and sends `Add`. Only Smithereen uses it, for walls.
- **FEP-5624 (reply control):** stalled. The open question was who the authority is: the parent's
  author or the root's. Its discussion led to 7888 (the context owner decides) and 7458 (the replies
  owner decides). We already read Mastodon's `canReply` / `replyApproval`.

## What we adopt

1. **`replies` per FEP-7458, filled by the parent's owner.** Every local post advertises
   `replies` from the moment it's made, so 7458 consumers don't read it as closed and Mastodon can
   crawl it. The collection itself is made on the first reply (write cut 1). Until then, a fetch
   gets an empty OrderedCollection, served only to someone who may read the post. Reply policies
   (`canReply`, approval) decide what gets in. The `Add` that 7458 recommends sending is deferred:
   consumers that pull from the origin already see the collection.
2. **`context` and `contextHistory` per FEP-7888 and FEP-f228, owned by the root's author.** A
   top-level post advertises `context` and `contextHistory` from the start, and both are made on
   the first reply. Until then, `context` serves the root alone (f228 requires at least the root),
   and history should expose the original, readable root Create (not an empty success). New local root Create activities with an advertised history receive the history `context` pointer in their normal activity write, before any delivery. On first reply the same exact stored Create ID is added to the materialized history; if its lookup is temporarily unavailable or forbidden, later accepted replies retry with one bounded membership lookup, skipping the Create read and writes once already present; lookup is limited to the author's own outbox in the root Pod and checked against the requesting reader's ACL. A successful read of materialized history (including pages) must still satisfy the current root post's ACL, even if independently readable activity records remain after a withdrawal. An ambiguous, missing or inaccessible original activity is not synthesized. Historical activities lacking the pointer are not rewritten, and already-materialized histories missing their root Create still require separately qualified repair. The root's Pod adds each reply it receives, whether it comes from another
   Pod on this provider or from another server. Before adding, it checks that the reply's chain
   leads to a root in its own Pod, by reading its own data. It also checks reply policies. Today
   only the owner's own replies get in. `attributedTo` on the context is the root's author.
   SemApps' collection formatter drops stored `attributedTo` and `contextHistory`, so a middleware
   adds both to the served context collection (FEP-f228 consumers need the history link).
   Servers that keep their own `context`, such as Mastodon, send a reply to a reply without ours.
   The root's Pod then walks `inReplyTo` up to 8 posts, fetching each from its own server (pull
   from origin) and requiring the fetched id to match, until it reaches a post in the Pod.
3. **Replies copy the parent's `context`** when the parent can be read from this provider (a local
   Pod or a cached remote copy), as 7888 asks.
4. **Deferred:** FEP-171b (needs object integrity proofs first), FEP-400e (`target` writes into
   someone's collection; no reply use beyond Smithereen), and sending `Add` for every accepted reply
   (7458/7888). Each of these adds outgoing deliveries, which pulling from the origin doesn't need.

## Gap to close in the same PR

Replies between two Pods on this provider are delivered locally. That path skips the
`activitypub.inbox.post` hook where the reply-policy precheck runs. The root owner's addition
in (2) checks the policy itself, so a reply that isn't allowed never reaches `context`.
The same gap for `replies` (SemApps' ReplyService) gets the same check.

## ATProto

ATProto threads are built from `reply.root` and `reply.parent` strong refs, and the AppView
assembles them. The `context` and `replies` collections are the ActivityPub side of the same
thread. A thread's root and parent map to the root's `context` and the parent's `replies`. Nothing
here changes the ATProto records.

Sources: w3.org/TR/activitypub; W3C AP Primer, Replies; w3id.org/fep/7458; w3id.org/fep/7888;
w3id.org/fep/f228; w3id.org/fep/171b; helge.codeberg.page/fep/final/fep-400e;
SocialHub "FEP-5624: Per-object reply control policies"; SocialHub "Backfilling conversations:
two approaches"; Mastodon 4.5 release notes.

## Who may reply (Jan 1, 2027)

A post can limit who replies with GoToSocial's `interactionPolicy.canReply`
([interaction controls](https://docs.gotosocial.org/en/latest/federation/interaction_controls/)). The Pod:

- completes it on the way out: the author and the people the post mentions are always in the list, and "nobody" is the
  author alone, never an empty list, which GoToSocial reads as "anyone";
- keeps it when an edit leaves it out, and refuses the edit when the stored post can't be read;
- refuses replies it doesn't allow, from this provider and from other servers;
- answers a `ReplyRequest` with an `Accept` and a `ReplyAuthorization` stamp, kept in `<pod>/data/reply-authorizations/`,
  or with a `Reject`. It says nothing when it can't tell, and nothing about posts that are not public;
- checks another server's limit before one of its people replies, and lets through what it can't tell.

The older `canReply` at the top of a post (FEP-5624) still works, and wins where a post has both. Servers that know
neither still show their own people's replies to each other; no server can prevent that.

## Off switches

All of this is on by default. `SEMAPPS_LAZY_POST_COLLECTIONS=false` makes the collections up front
again; `SEMAPPS_CONVERSATION_RECORD_RECEIVED=false` stops the root's Pod adding received replies and
the local reply-policy check on `replies`.
