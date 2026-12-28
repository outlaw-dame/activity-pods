// An approved app reaches, in the owner's files and collections containers, only what it added itself: it can add
// files (and collections with apods:CreateCollection), read and change those, and nothing else there. Removing the app
// takes all of that away, and approving it again gives back what it made. Checked against a small WebACL model with
// container default rights and groups, as SemApps evaluates them.
jest.mock('@semapps/ldp', () => ({
  arrayOf: (value: unknown) => (value == null ? [] : ([] as unknown[]).concat(value)),
  ControlledContainerMixin: {},
  getWebIdFromUri: (uri: string) => uri
}));
const { AccessAuthorizationsService: service } = require('../services/sai/access-authorizations.mts');
const { AppCreatorRightsMiddleware } = require('../middlewares/app-creator-rights.mts');
const { appCreatorGroupUri, appCollectionsGroupUri, podOwnerOfUri } = require('../utils/app-creator-rights.mts');

const baseUrl = 'https://provider.example/';
const owner = 'https://provider.example/alice';
const appA = 'https://paper.example/app';
const appB = 'https://other.example/app';
const FILES = `${owner}/data/semapps/file`;
const COLLECTIONS = `${owner}/data/as/collection`;
const ACTIVITIES = `${owner}/data/as/activity`;
const OWNER_UPLOAD = `${owner}/data/owner-photo`;
const FOLLOWERS = `${owner}/followers`;
const BOOKMARKS = `${owner}/bookmarks`;

type Mode = 'read' | 'write' | 'append' | 'control';
const MODES: Mode[] = ['read', 'write', 'append', 'control'];
type Rights = Record<string, any>;

/** WebACL as SemApps evaluates it: own rights, plus the default rights of every container that holds the resource. */
class Wac {
  // `${resource}|${default?}|${mode}` -> agents (agent URI, or `group:<uri>`, or `anon`)
  acl = new Map<string, Set<string>>();
  groups = new Map<string, Set<string>>();
  parents = new Map<string, string>();

  private key(resource: string, isDefault: boolean, mode: Mode) {
    return `${resource}|${isDefault ? 'd' : ''}|${mode}`;
  }
  private agents(rights: Rights) {
    const out: [string, Rights][] = [];
    if (rights.anon) out.push(['anon', rights.anon]);
    if (rights.user?.uri) for (const uri of [].concat(rights.user.uri)) out.push([uri, rights.user]);
    if (rights.group?.uri) for (const uri of [].concat(rights.group.uri)) out.push([`group:${uri}`, rights.group]);
    return out;
  }
  apply(resource: string, rights: Rights, add: boolean) {
    for (const [isDefault, part] of [
      [false, rights],
      [true, rights.default || {}]
    ] as [boolean, Rights][]) {
      for (const [agent, modes] of this.agents(part)) {
        for (const mode of MODES) {
          if (!modes[mode]) continue;
          const k = this.key(resource, isDefault, mode);
          if (add) {
            if (!this.acl.has(k)) this.acl.set(k, new Set());
            this.acl.get(k)!.add(agent);
          } else {
            this.acl.get(k)?.delete(agent);
          }
        }
      }
    }
  }
  private matches(agents: Set<string> | undefined, webId: string) {
    if (!agents) return false;
    if (agents.has('anon') || agents.has(webId)) return true;
    for (const agent of agents) {
      if (agent.startsWith('group:') && this.groups.get(agent.slice(6))?.has(webId)) return true;
    }
    return false;
  }
  can(webId: string, resource: string, mode: Mode): boolean {
    const modes: Mode[] = mode === 'append' ? ['append', 'write'] : [mode];
    for (const m of modes) {
      if (this.matches(this.acl.get(this.key(resource, false, m)), webId)) return true;
      for (let p = this.parents.get(resource); p; p = this.parents.get(p)) {
        if (this.matches(this.acl.get(this.key(p, true, m)), webId)) return true;
      }
    }
    return false;
  }
}

interface Setup {
  wac: Wac;
  authorizations: { grantee: string; rights: string[] }[];
  dataAuthorizations: { grantee: string; registration: string; modes: string[] }[];
  calls: [string, any, any?][];
  ctx: (params?: Record<string, unknown>) => any;
}

function setup(): Setup {
  const wac = new Wac();
  for (const r of [OWNER_UPLOAD]) wac.parents.set(r, FILES);
  for (const r of [FOLLOWERS, BOOKMARKS]) wac.parents.set(r, COLLECTIONS);
  const s: Setup = {
    wac,
    authorizations: [],
    dataAuthorizations: [],
    calls: [],
    ctx: () => undefined
  };
  const call = async (name: string, args: any, opts?: any): Promise<unknown> => {
    s.calls.push([name, args, opts]);
    switch (name) {
      case 'activitypub.activity.getContainerUri':
        return ACTIVITIES;
      case 'activitypub.collection.getContainerUri':
        return COLLECTIONS;
      case 'files.getContainerUri':
        return FILES;
      case 'access-authorizations.getForApp':
        return s.authorizations
          .filter(a => a.grantee === args.appUri)
          .map(a => ({ 'interop:grantee': a.grantee, 'apods:hasSpecialRights': a.rights }));
      case 'data-authorizations.getForApp':
        return s.dataAuthorizations
          .filter(a => a.grantee === args.appUri)
          .map(a => ({ 'interop:hasDataRegistration': a.registration, 'interop:accessMode': a.modes }));
      case 'webacl.resource.addRights':
        wac.apply(args.resourceUri, args.additionalRights || args.newRights, true);
        return undefined;
      case 'webacl.resource.removeRights':
        wac.apply(args.resourceUri, args.rights, false);
        return undefined;
      case 'webacl.group.exist':
        return wac.groups.has(args.groupUri);
      case 'webacl.group.create':
        if (wac.groups.has(args.groupUri)) throw new Error('Group already exists');
        wac.groups.set(args.groupUri, new Set());
        wac.apply(args.groupUri, { user: { uri: args.webId, read: true, write: true, control: true } }, true);
        return { groupUri: args.groupUri };
      case 'webacl.group.isMember':
        return wac.groups.get(args.groupUri)?.has(args.memberId) === true;
      case 'webacl.group.addMember':
        wac.groups.get(args.groupUri)?.add(args.memberUri);
        return undefined;
      case 'webacl.group.removeMember':
        wac.groups.get(args.groupUri)?.delete(args.memberUri);
        return undefined;
      default:
        throw new Error(`Unexpected call ${name}`);
    }
  };
  s.ctx = (params = {}) => ({ params, meta: {}, call });
  return s;
}

/** Approves an authorization for the app (the after-hook of its creation). */
async function approve(s: Setup, appUri: string, rights: string[]) {
  s.authorizations.push({ grantee: appUri, rights });
  await service.actions.addPermissionsFromSpecialRights(s.ctx({ podOwner: owner, appUri, specialRightsUris: rights }));
}
/** Removes one of the app's authorizations (the after-hook of its deletion). */
async function revoke(s: Setup, appUri: string, rights: string[]) {
  const i = s.authorizations.findIndex(a => a.grantee === appUri && a.rights.join() === rights.join());
  s.authorizations.splice(i, 1);
  await service.actions.removePermissionsFromSpecialRights(
    s.ctx({ podOwner: owner, appUri, specialRightsUris: rights })
  );
}
/** The app adds a resource to a container, through ldp.container.post and the creator-rights middleware. */
async function create(s: Setup, webId: string, containerUri: string, slug: string, fail = false) {
  const resourceUri = `${owner}/data/${slug}`;
  const next = jest.fn(async () => {
    if (fail) throw new Error('store failed');
    s.wac.parents.set(resourceUri, containerUri);
    // SemApps' collections container gives its creator read, write and control (newResourcesPermissions)
    if (containerUri === COLLECTIONS && webId !== 'system' && webId !== 'anon') {
      s.wac.apply(
        resourceUri,
        { anon: { read: true }, user: { uri: webId, read: true, write: true, control: true } },
        true
      );
    }
    return resourceUri;
  });
  const handler = AppCreatorRightsMiddleware({ baseUrl }).localAction(next, { name: 'ldp.container.post' });
  const ctx = s.ctx({ containerUri, resource: {} });
  ctx.meta.webId = webId;
  await handler(ctx);
  return resourceUri;
}

describe('files and collections an app can reach', () => {
  test('an app with no special rights can upload, and reads or changes only its own uploads', async () => {
    const s = setup();
    await approve(s, appA, []);
    await approve(s, appB, []);

    expect(s.wac.can(appA, FILES, 'append')).toBe(true);
    expect(s.wac.can(appA, FILES, 'read')).toBe(false);
    expect(s.wac.can(appA, FILES, 'write')).toBe(false);
    for (const mode of MODES) expect(s.wac.can(appA, OWNER_UPLOAD, mode)).toBe(false);

    const mine = await create(s, appA, FILES, 'a-photo');
    const theirs = await create(s, appB, FILES, 'b-photo');
    expect(s.wac.can(appA, mine, 'read')).toBe(true);
    expect(s.wac.can(appA, mine, 'write')).toBe(true);
    expect(s.wac.can(appA, mine, 'control')).toBe(false);
    for (const mode of MODES) expect(s.wac.can(appA, theirs, mode)).toBe(false);
    for (const mode of MODES) expect(s.wac.can(appB, mine, mode)).toBe(false);
  });

  test('without apods:CreateCollection an app gets nothing on collections', async () => {
    const s = setup();
    await approve(s, appA, ['apods:ReadOutbox']);
    for (const target of [COLLECTIONS, FOLLOWERS, BOOKMARKS]) {
      for (const mode of MODES) expect(s.wac.can(appA, target, mode)).toBe(false);
    }
  });

  test('with apods:CreateCollection an app makes collections and changes only those', async () => {
    const s = setup();
    await approve(s, appA, ['apods:CreateCollection']);
    await approve(s, appB, ['apods:CreateCollection']);

    expect(s.wac.can(appA, COLLECTIONS, 'append')).toBe(true);
    expect(s.wac.can(appA, COLLECTIONS, 'write')).toBe(false);
    for (const target of [FOLLOWERS, BOOKMARKS]) {
      expect(s.wac.can(appA, target, 'write')).toBe(false);
      expect(s.wac.can(appA, target, 'append')).toBe(false);
      expect(s.wac.can(appA, target, 'read')).toBe(false);
    }

    const mine = await create(s, appA, COLLECTIONS, 'a-likes');
    const theirs = await create(s, appB, COLLECTIONS, 'b-likes');
    expect(s.wac.can(appA, mine, 'write')).toBe(true);
    expect(s.wac.can(appA, mine, 'read')).toBe(true);
    // No control (resharing) and no rights to the app itself, which would outlive its removal
    expect(s.wac.can(appA, mine, 'control')).toBe(false);
    expect(s.wac.acl.get(`${mine}||write`)?.has(appA)).toBe(false);
    expect(s.wac.can(appA, theirs, 'write')).toBe(false);
    // SemApps' public read on a new collection stays
    expect(s.wac.can('anon', mine, 'read')).toBe(true);
  });

  test('removing the app takes away every right, and approving it again gives back only what it made', async () => {
    const s = setup();
    await approve(s, appA, ['apods:CreateCollection']);
    const photo = await create(s, appA, FILES, 'a-photo');
    const likes = await create(s, appA, COLLECTIONS, 'a-likes');

    await revoke(s, appA, ['apods:CreateCollection']);
    for (const target of [photo, FILES, COLLECTIONS]) {
      for (const mode of MODES) expect(s.wac.can(appA, target, mode)).toBe(false);
    }
    // The collection stays public to read, like every collection SemApps makes
    for (const mode of ['write', 'append', 'control'] as Mode[]) expect(s.wac.can(appA, likes, mode)).toBe(false);

    await approve(s, appA, ['apods:CreateCollection']);
    expect(s.wac.can(appA, photo, 'write')).toBe(true);
    expect(s.wac.can(appA, likes, 'write')).toBe(true);
    expect(s.wac.can(appA, OWNER_UPLOAD, 'read')).toBe(false);
    expect(s.wac.can(appA, FOLLOWERS, 'write')).toBe(false);
  });

  test("removing one of the app's authorizations keeps what its others give", async () => {
    const s = setup();
    await approve(s, appA, ['apods:CreateCollection', 'apods:ReadInbox']);
    await approve(s, appA, ['apods:PostOutbox']);
    const photo = await create(s, appA, FILES, 'a-photo');

    await revoke(s, appA, ['apods:PostOutbox']);
    expect(s.wac.can(appA, COLLECTIONS, 'append')).toBe(true);
    expect(s.wac.can(appA, FILES, 'append')).toBe(true);
    expect(s.wac.can(appA, photo, 'write')).toBe(true);
    // apods:ReadInbox gives nothing on the activities container (middlewares/app-control.mts reads them)
    expect(s.wac.acl.get(`${ACTIVITIES}|d|read`)?.has(appA) ?? false).toBe(false);

    // Making an authorization without apods:CreateCollection does not take it from the other one
    await approve(s, appA, ['apods:PostOutbox']);
    expect(s.wac.can(appA, COLLECTIONS, 'append')).toBe(true);

    await revoke(s, appA, ['apods:CreateCollection', 'apods:ReadInbox']);
    expect(s.wac.can(appA, COLLECTIONS, 'append')).toBe(false);
    expect(s.wac.acl.get(`${ACTIVITIES}|d|read`)?.has(appA) ?? false).toBe(false);
    // Still approved for something: it keeps its uploads
    expect(s.wac.can(appA, FILES, 'append')).toBe(true);
    expect(s.wac.can(appA, photo, 'write')).toBe(true);
  });

  test('the old grants on the whole containers are taken off, including write on files after removal', async () => {
    const s = setup();
    // What the old code gave every app that was not capability-only
    s.wac.apply(
      COLLECTIONS,
      { default: { user: { uri: appA, read: true, write: true } }, user: { uri: appA, write: true } },
      true
    );
    s.wac.apply(
      FILES,
      { default: { user: { uri: appA, read: true, write: true } }, user: { uri: appA, write: true } },
      true
    );
    expect(s.wac.can(appA, FOLLOWERS, 'write')).toBe(true);
    expect(s.wac.can(appA, OWNER_UPLOAD, 'write')).toBe(true);

    s.authorizations.push({ grantee: appA, rights: [] });
    await service.actions.reconcileAppRights(s.ctx({ podOwner: owner, appUri: appA }));
    expect(s.wac.can(appA, FOLLOWERS, 'write')).toBe(false);
    expect(s.wac.can(appA, BOOKMARKS, 'read')).toBe(false);
    expect(s.wac.can(appA, OWNER_UPLOAD, 'write')).toBe(false);
    expect(s.wac.can(appA, OWNER_UPLOAD, 'read')).toBe(false);
    expect(s.wac.can(appA, FILES, 'append')).toBe(true);

    // Old grants on an app that is then removed
    s.wac.apply(FILES, { user: { uri: appA, write: true } }, true);
    await revoke(s, appA, []);
    expect(s.wac.can(appA, FILES, 'write')).toBe(false);
    expect(s.wac.can(appA, FILES, 'append')).toBe(false);
  });

  test('a data grant the owner approved on the files container stays', async () => {
    const s = setup();
    s.dataAuthorizations.push({ grantee: appA, registration: FILES, modes: ['acl:Read', 'acl:Write'] });
    // The data grant's WebACL rights (data-authorizations.mts): the same triples as the old special-rights grant
    s.wac.apply(
      FILES,
      { user: { uri: appA, read: true, write: true }, default: { user: { uri: appA, read: true, write: true } } },
      true
    );
    await approve(s, appA, []);
    expect(s.wac.can(appA, OWNER_UPLOAD, 'read')).toBe(true);
    expect(s.wac.can(appA, OWNER_UPLOAD, 'write')).toBe(true);
  });

  test('approving again does not re-add the app to its groups (each add clears all its cached rights)', async () => {
    const s = setup();
    await approve(s, appA, ['apods:CreateCollection']);
    await approve(s, appA, ['apods:PostOutbox']);
    await service.actions.reconcileAppRights(s.ctx({ podOwner: owner, appUri: appA }));
    const adds = s.calls.filter(([name]) => name === 'webacl.group.addMember');
    expect(adds.map(([, args]) => args.groupUri)).toEqual([
      appCreatorGroupUri(owner, appA),
      appCollectionsGroupUri(owner, appA)
    ]);
  });

  test('a read-only data grant on the files container keeps read, and the old write goes', async () => {
    const s = setup();
    s.dataAuthorizations.push({ grantee: appA, registration: FILES, modes: ['acl:Read'] });
    // The read-only data grant's triples, and the old special-rights grant on top
    s.wac.apply(FILES, { user: { uri: appA, read: true }, default: { user: { uri: appA, read: true } } }, true);
    s.wac.apply(
      FILES,
      { user: { uri: appA, write: true }, default: { user: { uri: appA, read: true, write: true } } },
      true
    );
    s.authorizations.push({ grantee: appA, rights: [] });
    await revoke(s, appA, []);
    expect(s.wac.can(appA, OWNER_UPLOAD, 'read')).toBe(true);
    expect(s.wac.can(appA, OWNER_UPLOAD, 'write')).toBe(false);
    expect(s.wac.can(appA, FILES, 'write')).toBe(false);
  });

  test('capability-only authorizations give nothing on files or collections', async () => {
    const s = setup();
    await approve(s, appA, ['apods:WriteBlocks']);
    expect(s.calls).toEqual([]);
    await approve(s, appA, ['apods:CreateGroup', 'apods:ReadGroups']);
    expect(s.calls).toEqual([]);
    for (const mode of MODES) expect(s.wac.can(appA, FILES, mode)).toBe(false);
  });

  test('the creator rights middleware leaves the owner, system, anon, other containers and failures alone', async () => {
    const s = setup();
    await approve(s, appA, ['apods:CreateCollection']);
    s.calls = [];
    await create(s, owner, FILES, 'owner-file');
    await create(s, 'system', COLLECTIONS, 'sys-coll');
    await create(s, 'anon', FILES, 'anon-file');
    await create(s, appA, `${owner}/data/as/note`, 'a-note');
    await expect(create(s, appA, FILES, 'broken', true)).rejects.toThrow('store failed');
    expect(s.calls.filter(([name]) => name.startsWith('webacl.'))).toEqual([]);
  });
});

describe('app groups', () => {
  test('are outside the part of _groups that apps can create groups in, and differ per app and Pod', () => {
    const group = appCreatorGroupUri(owner, appA);
    expect(group.startsWith('https://provider.example/_groups/_apps/alice/')).toBe(true);
    expect(group.startsWith('https://provider.example/_groups/alice/')).toBe(false);
    expect(appCreatorGroupUri(owner, appB)).not.toBe(group);
    expect(appCreatorGroupUri('https://provider.example/bob', appA)).not.toBe(group);
    expect(appCollectionsGroupUri(owner, appA)).toBe(`${group}-collections`);
    expect(
      appCreatorGroupUri('https://host.example/pods/alice', appA).startsWith(
        'https://host.example/pods/_groups/_apps/alice/'
      )
    ).toBe(true);
  });

  test('podOwnerOfUri only names Pods of this provider', () => {
    expect(podOwnerOfUri(baseUrl, `${owner}/data/x`)).toBe(owner);
    expect(podOwnerOfUri(baseUrl, 'https://evil.example/alice/data/x')).toBe(null);
    expect(podOwnerOfUri(baseUrl, 'https://provider.example/')).toBe(null);
    expect(podOwnerOfUri('https://host.example/pods/', 'https://host.example/pods/alice/x')).toBe(
      'https://host.example/pods/alice'
    );
    expect(podOwnerOfUri('https://host.example/pods/', 'https://host.example/other/alice')).toBe(null);
    expect(podOwnerOfUri(baseUrl, 'not a url')).toBe(null);
  });
});

describe('activities an app can reach', () => {
  test('apods:ReadInbox and apods:ReadOutbox give no read on the whole activities container', async () => {
    const s = setup();
    await approve(s, appA, ['apods:ReadInbox']);
    await approve(s, appB, ['apods:ReadOutbox']);
    expect(s.wac.can(appA, ACTIVITIES, 'read')).toBe(false);
    expect(s.wac.can(appB, ACTIVITIES, 'read')).toBe(false);
  });

  test('the old read on every activity is taken off, unless a data grant on the container gives it', async () => {
    const s = setup();
    for (const app of [appA, appB]) {
      s.wac.apply(ACTIVITIES, { default: { user: { uri: app, read: true } } }, true);
      s.authorizations.push({ grantee: app, rights: ['apods:ReadInbox'] });
    }
    s.dataAuthorizations.push({ grantee: appB, registration: ACTIVITIES, modes: ['acl:Read'] });

    await service.actions.reconcileAppRights(s.ctx({ podOwner: owner, appUri: appA }));
    await service.actions.reconcileAppRights(s.ctx({ podOwner: owner, appUri: appB }));
    expect(s.wac.acl.get(`${ACTIVITIES}|d|read`)?.has(appA)).toBe(false);
    expect(s.wac.acl.get(`${ACTIVITIES}|d|read`)?.has(appB)).toBe(true);
  });

  test('an app left with only capability rights loses the old read too', async () => {
    const s = setup();
    s.wac.apply(ACTIVITIES, { default: { user: { uri: appA, read: true } } }, true);
    await service.actions.reconcileAppRights(s.ctx({ podOwner: owner, appUri: appA }));
    expect(s.wac.acl.get(`${ACTIVITIES}|d|read`)?.has(appA)).toBe(false);
  });
});
