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
export function grantableScope(requested: readonly string[]): { scope: string; refusal?: undefined } | { scope: ''; refusal: string } {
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
  'app.bsky.actor.profile': 'your public profile',
  'app.bsky.feed.post': 'posts',
  'app.bsky.feed.like': 'likes',
  'app.bsky.feed.repost': 'reposts',
  'app.bsky.graph.follow': 'follows',
  'app.bsky.graph.block': 'blocks'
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

function describe(scope: string): string | null {
  if (scope === 'transition:generic') {
    return 'Create, update and delete any public record, upload files of any type, change your Bluesky preferences and mutes, and use Bluesky as you';
  }
  if (scope === 'transition:chat.bsky') return 'Read and send your Bluesky chat messages, if it also has the general access';
  const repo = RepoPermission.fromString(scope);
  if (repo) {
    const what = (repo.collection as readonly string[]).includes('*')
      ? 'any public record'
      : list(repo.collection.map(name => (Object.hasOwn(RECORD_NAMES, name) ? RECORD_NAMES[name]! : `${name} records`)));
    return `${capitalized(list(repo.action))} ${what}`;
  }
  const blob = BlobPermission.fromString(scope);
  if (blob) {
    return `Upload ${list(blob.accept.map(type => (Object.hasOwn(MEDIA_NAMES, type) ? MEDIA_NAMES[type]! : `${type} files`)))}`;
  }
  const rpc = RpcPermission.fromString(scope);
  if (rpc) {
    const methods = (rpc.lxm as readonly string[]).includes('*') ? 'any method' : list(rpc.lxm);
    return `Call ${methods} as you on ${rpc.aud === '*' ? 'any service' : rpc.aud}`;
  }
  const identity = IdentityPermission.fromString(scope);
  if (identity) {
    return identity.attr === '*'
      ? 'Change your ATProto identity, including moving your account to another server'
      : 'Change your handle (this server does not let apps do this)';
  }
  if (AccountPermission.fromString(scope) || scope === 'transition:email') {
    return 'Use your account details, such as your email address (this server does not let apps do this)';
  }
  return null;
}

/** What each permission outside spaces lets the app do. Every sign-in shows the app who the person is. */
export function describePermissions(scope: string): string[] {
  const lines = ['See your account name and that you signed in'];
  for (const item of new Set(scope.split(/\s+/u).filter(Boolean).slice(0, MAX_SCOPES))) {
    const line = describe(item);
    if (line) lines.push(line);
  }
  return lines;
}
