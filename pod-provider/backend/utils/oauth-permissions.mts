/**
 * The ATProto permissions an app asks for (https://atproto.com/specs/permission): which of them this server can grant,
 * and what they mean in plain words for the approval page. The sidecar enforces them on every call
 * (fedify-sidecar/src/at-adapter/oauth/OAuthScopePolicy.ts), with the same parser.
 */
import {
  AccountPermission,
  BlobPermission,
  IdentityPermission,
  isAtprotoOauthScope,
  RepoPermission,
  RpcPermission
} from '@atproto/oauth-scopes';

/** The most scopes one app may ask for; the sidecar reads as many. */
export const MAX_SCOPES = 256;

/**
 * The scope to record for a request: each scope once, without those this server does not understand. The spec has an
 * authorization server ignore those, and the token answer tells the app what it was granted.
 */
export function grantableScope(
  requested: readonly string[]
): { scope: string; refusal?: undefined } | { scope: ''; refusal: string } {
  const scopes = [...new Set(requested)];
  if (!scopes.includes('atproto')) return { scope: '', refusal: 'scope must include atproto' };
  if (scopes.length > MAX_SCOPES) return { scope: '', refusal: `at most ${MAX_SCOPES} scopes can be requested` };
  // Permission sets are replaced by their permissions before this (utils/oauth-permission-sets.mts); one left here
  // was never looked up, so it is refused rather than dropped.
  if (scopes.some(scope => scope === 'include' || /^include[:?]/u.test(scope))) {
    return { scope: '', refusal: 'permission sets (include:) must be resolved before they are granted' };
  }
  return { scope: scopes.filter(isAtprotoOauthScope).join(' ') };
}

/** Names for the records people know; any other is shown by its collection. */
const RECORD_NAMES: Readonly<Record<string, string>> = {
  'app.bsky.actor.profile': 'my public profile',
  'app.bsky.feed.post': 'posts',
  'app.bsky.feed.like': 'likes',
  'app.bsky.feed.repost': 'reposts',
  'app.bsky.feed.generator': 'feeds',
  'app.bsky.graph.follow': 'follows',
  'app.bsky.graph.block': 'blocks',
  'social.coves.feed.vote': 'votes in communities',
  'social.coves.community.comment': 'comments in communities'
};

/**
 * What an app may do with one kind of record people know, said as the Pod's approval screen says it for Solid-OIDC
 * apps (frontend config/messages/en.ts, app.authorization), when it may both create and delete it. When it may also
 * update it, RECORD_UPDATES says so too.
 */
const RECORD_DOINGS: Readonly<Record<string, string>> = {
  'app.bsky.feed.post': 'Post, reply and delete posts as me',
  'app.bsky.feed.like': 'Like and unlike posts for me',
  'app.bsky.feed.repost': 'Boost and unboost posts for me',
  'app.bsky.feed.generator': 'Publish and delete feeds as me',
  'app.bsky.graph.follow': 'Follow and unfollow people for me',
  'app.bsky.graph.block': 'Block and unblock accounts for me',
  'social.coves.feed.vote': 'Vote on posts in communities for me',
  'social.coves.community.comment': 'Comment in communities and delete comments as me'
};
const RECORD_UPDATES: Readonly<Record<string, string>> = {
  'app.bsky.feed.post': 'Post, reply, edit and delete posts as me',
  'app.bsky.feed.generator': 'Publish, edit and delete feeds as me',
  'social.coves.community.comment': 'Comment in communities, and edit and delete comments as me'
};
const MEDIA_NAMES: Readonly<Record<string, string>> = {
  '*/*': 'files of any type',
  'image/*': 'images',
  'video/*': 'videos',
  'audio/*': 'audio'
};

function list(items: readonly string[]): string {
  return items.length < 2 ? items.join('') : `${items.slice(0, -1).join(', ')} and ${items.at(-1)}`;
}

function capitalized(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1);
}

function describe(scope: string): string[] {
  if (scope === 'transition:generic') {
    return [
      'Create, change and delete any of my public records, upload files of any type, change my Bluesky settings and mutes, and use Bluesky as me'
    ];
  }
  if (scope === 'transition:chat.bsky')
    return ['Read and send my Bluesky chat messages, if it also has the general access'];
  const repo = RepoPermission.fromString(scope);
  if (repo) {
    const collections = repo.collection as readonly string[];
    if (collections.includes('*')) return [`${capitalized(list(repo.action))} any of my public records`];
    const actions = repo.action as readonly string[];
    // A kind of record people know, which the app may create and delete: in the words of the Solid-OIDC screen.
    const known =
      actions.includes('create') && actions.includes('delete')
        ? collections.filter(name => Object.hasOwn(RECORD_DOINGS, name))
        : [];
    const others = collections.filter(name => !known.includes(name));
    const updates = actions.includes('update');
    const lines: string[] = [];
    for (const name of known) {
      if (!updates) lines.push(RECORD_DOINGS[name]!);
      else if (Object.hasOwn(RECORD_UPDATES, name)) lines.push(RECORD_UPDATES[name]!);
      else lines.push(RECORD_DOINGS[name]!, `Update ${RECORD_NAMES[name]} for me`);
    }
    if (others.length) {
      const what = list(
        others.map(name => (Object.hasOwn(RECORD_NAMES, name) ? RECORD_NAMES[name]! : `${name} records`))
      );
      lines.push(`${capitalized(list(repo.action))} ${what} for me`);
    }
    return lines;
  }
  const blob = BlobPermission.fromString(scope);
  if (blob) {
    return [
      `Upload ${list(blob.accept.map(type => (Object.hasOwn(MEDIA_NAMES, type) ? MEDIA_NAMES[type]! : `${type} files`)))} for me`
    ];
  }
  const rpc = RpcPermission.fromString(scope);
  if (rpc) {
    const methods = (rpc.lxm as readonly string[]).includes('*') ? 'any method' : list(rpc.lxm);
    return [`Call ${methods} as me on ${rpc.aud === '*' ? 'any service' : rpc.aud}`];
  }
  const identity = IdentityPermission.fromString(scope);
  if (identity) {
    return [
      identity.attr === '*'
        ? 'Change my ATProto identity, including moving my account to another server'
        : 'Change my handle (this Pod does not let apps do this)'
    ];
  }
  if (AccountPermission.fromString(scope) || scope === 'transition:email') {
    return ['Use my account details, such as my email address (this Pod does not let apps do this)'];
  }
  return [];
}

/**
 * What each permission outside spaces lets the app do, in the first person as the Pod's approval screen for
 * Solid-OIDC apps says it. Every sign-in shows the app who the person is.
 */
export function describePermissions(scope: string): string[] {
  const lines = ['See my account name and that I signed in'];
  for (const item of new Set(scope.split(/\s+/u).filter(Boolean).slice(0, MAX_SCOPES))) {
    for (const line of describe(item)) if (!lines.includes(line)) lines.push(line);
  }
  return lines;
}
