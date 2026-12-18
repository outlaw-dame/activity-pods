/**
 * The device side of end-to-end encrypted DMs on ActivityPub ("MLS in ActivityPub",
 * https://swicg.github.io/activitypub-e2ee/, as Bonfire and Emissary do them), on ts-mls (RFC 9420).
 *
 * The client never talks to the network: each method returns the activities to post to the actor's outbox, and
 * receive() takes the activities the Pod keeps in the actor's messages collection. So it works the same in any
 * app and any Pod, and the keys stay on the device.
 *
 * Identity: each device's MLS credential is a basic credential whose identity is the actor URI, as the spec says.
 * Every message's sender is checked against the actor of the Create that carried it, so a member cannot speak as
 * another member even inside the conversation, and a server cannot pass one member's message off as another's.
 *
 * Several devices: each device publishes its own KeyPackages. Starting a conversation (or adding someone) adds
 * every KeyPackage given for each actor, the sender's other devices included, so every device gets the Welcome.
 */
import {
  createApplicationMessage,
  createCommit,
  createGroup,
  bytesToBase64,
  decodeGroupState,
  defaultCapabilities,
  defaultLifetime,
  emptyPskIndex,
  encodeGroupState,
  encodeMlsMessage,
  generateKeyPackage,
  getCiphersuiteFromName,
  getCiphersuiteImpl,
  joinGroup,
  processPrivateMessage,
  processPublicMessage,
  zeroOutUint8Array
} from 'ts-mls';
import type { CiphersuiteImpl, CiphersuiteName, ClientState, KeyPackage, MLSMessage, Proposal } from 'ts-mls';
import { defaultClientConfig } from 'ts-mls/clientConfig.js';
import { getGroupMembers } from 'ts-mls/clientState.js';
import { makeKeyPackageRef, verifyKeyPackage } from 'ts-mls/keyPackage.js';
import { decryptSenderData } from 'ts-mls/privateMessage.js';
import { getCredentialFromLeafIndex } from 'ts-mls/ratchetTree.js';
import { toLeafIndex } from 'ts-mls/treemath.js';
import { bytesToBase64Url, fromApObject, idOf, isHttpsUri, mlsTypeOf, typesOf } from './codec.ts';
import type { ApObject } from './codec.ts';
import {
  decodePlaintext,
  encodePlaintext,
  keyPackageCreate,
  keyPackageDelete,
  mlsMessageCreate
} from './activities.ts';
import type { Generator } from './activities.ts';
import type { MlsStore, StoredGroup, StoredKeyPackage } from './store.ts';

/** RFC 9420's mandatory-to-implement suite, which every MLS implementation speaks. */
export const DEFAULT_CIPHERSUITE: CiphersuiteName = 'MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519';
/** How long a used KeyPackage's private keys stay, for a second Welcome sent before it was withdrawn. */
export const CONSUMED_KEY_PACKAGE_GRACE_MS = 7 * 24 * 60 * 60 * 1000;
export const MAX_MEMBERS = 50;
const MAX_KEY_PACKAGES_PER_ACTOR = 10;

export interface MlsClientOptions {
  /** The actor this device speaks for. */
  actor: string;
  store: MlsStore;
  ciphersuite?: CiphersuiteName;
  /** The app, as the spec's `generator` on published KeyPackages. */
  generator?: Generator;
  now?: () => number;
}

export interface Participant {
  actor: string;
  /** The actor's KeyPackage objects, as fetchKeyPackages returns them. Each one is one device. */
  keyPackages: ApObject[];
}

export interface PublishedKeyPackage {
  ref: string;
  activity: ApObject;
}

export type ReceiveResult =
  | { kind: 'message'; conversation: string; groupId: string; sender: string; activity: ApObject }
  | { kind: 'joined'; conversation: string; groupId: string; sender: string; members: string[]; followUp: ApObject[] }
  | {
      kind: 'updated';
      conversation: string;
      groupId: string;
      sender: string;
      members: string[];
      /** People this change brought in, and people it took out, so the app can show who did what. */
      added: string[];
      left: string[];
      removed: boolean;
    }
  | { kind: 'ignored'; reason: string }
  | { kind: 'rejected'; reason: string };

export class MlsClientError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'MlsClientError';
  }
}

/**
 * Thrown by send() when the conversation's members are not the people the sender was shown, for example because
 * another member added someone since. Nothing was encrypted or sent.
 */
export class MlsMembersChangedError extends MlsClientError {
  readonly added: string[];
  readonly left: string[];
  readonly members: string[];
  constructor(members: string[], added: string[], left: string[]) {
    super('the people in this conversation changed: show them to the sender before sending');
    this.name = 'MlsMembersChangedError';
    this.members = members;
    this.added = added;
    this.left = left;
  }
}

function diffMembers(before: Iterable<string>, after: Iterable<string>): { added: string[]; left: string[] } {
  const a = new Set(before);
  const b = new Set(after);
  return { added: [...b].filter(m => !a.has(m)).sort(), left: [...a].filter(m => !b.has(m)).sort() };
}

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

function identityOf(credential: { credentialType: string; identity?: Uint8Array }): string | null {
  if (credential.credentialType !== 'basic' || !credential.identity) return null;
  try {
    const value = decoder.decode(credential.identity);
    return isHttpsUri(value) ? value : null;
  } catch {
    return null;
  }
}

function membersOf(state: ClientState): string[] {
  const out = new Set<string>();
  for (const leaf of getGroupMembers(state)) {
    const identity = identityOf(leaf.credential);
    if (!identity) throw new MlsClientError('a member has no actor URI as identity');
    out.add(identity);
  }
  return [...out].sort();
}

export class MlsClient {
  readonly actor: string;
  readonly ciphersuite: CiphersuiteName;
  #store: MlsStore;
  #impl: CiphersuiteImpl;
  #generator?: Generator;
  #now: () => number;

  static async create(options: MlsClientOptions): Promise<MlsClient> {
    const ciphersuite = options.ciphersuite ?? DEFAULT_CIPHERSUITE;
    const impl = await getCiphersuiteImpl(getCiphersuiteFromName(ciphersuite));
    return new MlsClient(options, ciphersuite, impl);
  }

  constructor(options: MlsClientOptions, ciphersuite: CiphersuiteName, impl: CiphersuiteImpl) {
    if (!isHttpsUri(options.actor)) throw new MlsClientError('actor must be an https URI');
    this.actor = options.actor;
    this.ciphersuite = ciphersuite;
    this.#store = options.store;
    this.#impl = impl;
    this.#generator = options.generator;
    this.#now = options.now ?? Date.now;
  }

  // ---- KeyPackages ----------------------------------------------------------------------------------------

  async #newKeyPackage(): Promise<{ publicPackage: KeyPackage; privatePackage: StoredKeyPackage['privatePackage'] }> {
    return generateKeyPackage(
      { credentialType: 'basic', identity: encoder.encode(this.actor) },
      defaultCapabilities(),
      defaultLifetime,
      [],
      this.#impl
    );
  }

  /**
   * New KeyPackages for this device, kept privately, with the Create activities that publish them. Also drops
   * the private keys of KeyPackages used more than a week ago.
   */
  async createKeyPackages(count = 1): Promise<PublishedKeyPackage[]> {
    if (!Number.isInteger(count) || count < 1 || count > MAX_KEY_PACKAGES_PER_ACTOR) {
      throw new MlsClientError(`count must be 1 to ${MAX_KEY_PACKAGES_PER_ACTOR}`);
    }
    return this.#store.exclusive(async () => {
      await this.#pruneKeyPackages();
      const out: PublishedKeyPackage[] = [];
      for (let i = 0; i < count; i += 1) out.push(await this.#publishNewKeyPackage());
      return out;
    });
  }

  async #publishNewKeyPackage(): Promise<PublishedKeyPackage> {
    const { publicPackage, privatePackage } = await this.#newKeyPackage();
    const ref = bytesToBase64Url(await makeKeyPackageRef(publicPackage, this.#impl.hash));
    const message: MLSMessage = { version: 'mls10', wireformat: 'mls_key_package', keyPackage: publicPackage };
    const activity = keyPackageCreate(this.actor, message, {
      ciphersuite: this.ciphersuite,
      generator: this.#generator
    });
    await this.#store.putKeyPackage({
      ref,
      publicPackage: encodeMlsMessage(message),
      privatePackage,
      createdAt: this.#now()
    });
    return { ref, activity };
  }

  /** Records the URI the Pod gave a published KeyPackage, so it can be withdrawn by URI once used. */
  async keyPackagePublished(ref: string, objectUri: string): Promise<void> {
    if (!isHttpsUri(objectUri)) throw new MlsClientError('KeyPackage URI must be https');
    await this.#store.exclusive(async () => {
      const kp = (await this.#store.listKeyPackages()).find(k => k.ref === ref);
      if (kp) await this.#store.putKeyPackage({ ...kp, objectUri });
    });
  }

  async #pruneKeyPackages() {
    const cutoff = this.#now() - CONSUMED_KEY_PACKAGE_GRACE_MS;
    for (const kp of await this.#store.listKeyPackages()) {
      if (kp.consumedAt !== undefined && kp.consumedAt < cutoff) {
        zeroOutUint8Array(kp.privatePackage.initPrivateKey);
        zeroOutUint8Array(kp.privatePackage.hpkePrivateKey);
        zeroOutUint8Array(kp.privatePackage.signaturePrivateKey);
        await this.#store.deleteKeyPackage(kp.ref);
      }
    }
  }

  /**
   * A peer's KeyPackage, checked: an MLS KeyPackage in our ciphersuite, signed by its own leaf, whose identity is
   * the actor it was listed under (and its attributedTo, when it says), still within its lifetime.
   */
  async #verifiedKeyPackage(actor: string, object: ApObject): Promise<KeyPackage> {
    const message = fromApObject(object, 'KeyPackage');
    if (message.wireformat !== 'mls_key_package') throw new MlsClientError('not a KeyPackage');
    const kp = message.keyPackage;
    const attributedTo = idOf(object.attributedTo);
    if (attributedTo !== null && attributedTo !== actor)
      throw new MlsClientError('KeyPackage is attributed to someone else');
    if (kp.cipherSuite !== this.ciphersuite) throw new MlsClientError(`KeyPackage uses ${kp.cipherSuite}`);
    if (identityOf(kp.leafNode.credential) !== actor) throw new MlsClientError('KeyPackage identity is not its actor');
    if (!(await verifyKeyPackage(kp, this.#impl.signature))) throw new MlsClientError('KeyPackage signature is wrong');
    const { lifetime } = kp.leafNode;
    const nowSeconds = BigInt(Math.floor(this.#now() / 1000));
    if (nowSeconds < lifetime.notBefore || nowSeconds > lifetime.notAfter)
      throw new MlsClientError('KeyPackage expired');
    return kp;
  }

  async #addProposals(participants: Participant[], ownRefs: Set<string>): Promise<Proposal[]> {
    const proposals: Proposal[] = [];
    const seen = new Set<string>();
    for (const participant of participants) {
      if (!isHttpsUri(participant.actor)) throw new MlsClientError('participant actor must be an https URI');
      if (participant.keyPackages.length > MAX_KEY_PACKAGES_PER_ACTOR) throw new MlsClientError('too many KeyPackages');
      let added = 0;
      for (const object of participant.keyPackages) {
        let kp: KeyPackage;
        try {
          kp = await this.#verifiedKeyPackage(participant.actor, object);
        } catch {
          continue; // one bad device must not stop the others
        }
        const ref = bytesToBase64Url(await makeKeyPackageRef(kp, this.#impl.hash));
        if (seen.has(ref) || ownRefs.has(ref)) continue;
        seen.add(ref);
        proposals.push({ proposalType: 'add', add: { keyPackage: kp } });
        added += 1;
      }
      if (!added && participant.actor !== this.actor) {
        throw new MlsClientError(`${participant.actor} has no usable KeyPackage`);
      }
    }
    return proposals;
  }

  // ---- Conversations ----------------------------------------------------------------------------------------

  #load(group: StoredGroup): ClientState {
    const decoded = decodeGroupState(group.state, 0);
    if (!decoded) throw new MlsClientError('stored conversation is unreadable');
    return { ...decoded[0], clientConfig: defaultClientConfig } as ClientState;
  }

  async #save(groupId: string, conversation: string, state: ClientState, createdAt?: number): Promise<StoredGroup> {
    const now = this.#now();
    const previous = await this.#store.getGroup(groupId);
    const group: StoredGroup = {
      groupId,
      conversation,
      state: encodeGroupState(state),
      members: membersOf(state),
      createdAt: previous?.createdAt ?? createdAt ?? now,
      lastActivityAt: now
    };
    await this.#store.putGroup(group);
    return group;
  }

  async #groupByConversation(conversation: string): Promise<StoredGroup> {
    const group = (await this.#store.listGroups()).find(
      g => g.conversation === conversation || g.groupId === conversation
    );
    if (!group) throw new MlsClientError('no such conversation on this device');
    return group;
  }

  async conversations(): Promise<StoredGroup[]> {
    return this.#store.listGroups();
  }

  /**
   * Starts an encrypted conversation with the given actors (and this actor's other devices, when listed). Returns
   * the Welcome to post: one Create, addressed to every member actor.
   */
  async startConversation(
    participants: Participant[],
    options: { conversation?: string } = {}
  ): Promise<{ conversation: string; groupId: string; activities: ApObject[] }> {
    return this.#store.exclusive(async () => {
      const others = participants.filter(p => p.actor !== this.actor);
      if (!others.length) throw new MlsClientError('a conversation needs someone else');
      const actors = new Set(participants.map(p => p.actor));
      if (actors.size + 1 > MAX_MEMBERS) throw new MlsClientError(`at most ${MAX_MEMBERS} people`);
      const proposals = await this.#addProposals(participants, new Set());

      const groupIdBytes = globalThis.crypto.getRandomValues(new Uint8Array(32));
      const groupId = bytesToBase64Url(groupIdBytes);
      const conversation = options.conversation ?? `urn:mls:group:${groupId}`;
      if (!isHttpsUri(conversation) && !conversation.startsWith('urn:'))
        throw new MlsClientError('conversation must be a URI');

      const own = await this.#newKeyPackage();
      const created = await createGroup(groupIdBytes, own.publicPackage, own.privatePackage, [], this.#impl);
      const commit = await createCommit(
        { state: created, cipherSuite: this.#impl },
        { extraProposals: proposals, ratchetTreeExtension: true }
      );
      if (!commit.welcome) throw new MlsClientError('no Welcome was made');
      await this.#save(groupId, conversation, commit.newState);
      commit.consumed.forEach(zeroOutUint8Array);

      const welcome: MLSMessage = { version: 'mls10', wireformat: 'mls_welcome', welcome: commit.welcome };
      const activity = mlsMessageCreate(this.actor, welcome, membersOf(commit.newState), {
        conversation,
        topology: 'FullMesh'
      });
      return { conversation, groupId, activities: [activity] };
    });
  }

  /**
   * Adds people, or new devices of existing members, to a conversation. Returns the commit for the current
   * members and the Welcome for everyone, each as a Create to post (in that order).
   */
  async addMembers(conversation: string, participants: Participant[]): Promise<ApObject[]> {
    return this.#store.exclusive(async () => {
      const group = await this.#groupByConversation(conversation);
      const state = this.#load(group);
      const before = membersOf(state);
      const existingRefs = new Set<string>();
      for (const leaf of getGroupMembers(state)) existingRefs.add(bytesToBase64Url(leaf.signaturePublicKey));
      const proposals = await this.#addProposals(participants, new Set());
      const fresh = proposals.filter(
        p =>
          p.proposalType === 'add' && !existingRefs.has(bytesToBase64Url(p.add.keyPackage.leafNode.signaturePublicKey))
      );
      if (!fresh.length) throw new MlsClientError('nothing new to add');
      if (new Set([...before, ...participants.map(p => p.actor)]).size > MAX_MEMBERS) {
        throw new MlsClientError(`at most ${MAX_MEMBERS} people`);
      }
      const commit = await createCommit(
        { state, cipherSuite: this.#impl },
        { extraProposals: fresh, ratchetTreeExtension: true }
      );
      if (!commit.welcome) throw new MlsClientError('no Welcome was made');
      const saved = await this.#save(group.groupId, group.conversation, commit.newState);
      commit.consumed.forEach(zeroOutUint8Array);
      const welcome: MLSMessage = { version: 'mls10', wireformat: 'mls_welcome', welcome: commit.welcome };
      return [
        mlsMessageCreate(this.actor, commit.commit, before, { conversation: group.conversation }),
        mlsMessageCreate(this.actor, welcome, saved.members, { conversation: group.conversation, topology: 'FullMesh' })
      ];
    });
  }

  /**
   * Encrypts an ActivityStreams object or activity (a Note, a Like, a Read...) for everyone in the conversation.
   *
   * `expectedMembers` is who the sender was shown as being in the conversation (their own actor may be left out).
   * When the conversation holds anyone else, or lacks anyone listed, nothing is sent and MlsMembersChangedError
   * says who changed, so a message never reaches a person the sender did not see. Mentions and addressing inside
   * the content never add anyone: only the conversation's members receive it.
   */
  async send(conversation: string, content: ApObject, options: { expectedMembers: string[] }): Promise<ApObject> {
    if (!options || !Array.isArray(options.expectedMembers)) {
      throw new MlsClientError('send needs expectedMembers: the people the sender was shown');
    }
    return this.#store.exclusive(async () => {
      const group = await this.#groupByConversation(conversation);
      const state = this.#load(group);
      const current = membersOf(state);
      const expected = new Set([...options.expectedMembers, this.actor]);
      const { added, left } = diffMembers(expected, current);
      if (added.length || left.length) throw new MlsMembersChangedError(current, added, left);
      const plaintext = encodePlaintext(this.actor, content);
      const result = await createApplicationMessage(state, plaintext, this.#impl);
      const saved = await this.#save(group.groupId, group.conversation, result.newState);
      result.consumed.forEach(zeroOutUint8Array);
      const message: MLSMessage = {
        version: 'mls10',
        wireformat: 'mls_private_message',
        privateMessage: result.privateMessage
      };
      return mlsMessageCreate(this.actor, message, saved.members, { conversation: group.conversation });
    });
  }

  // ---- Receiving --------------------------------------------------------------------------------------------

  /**
   * Applies one activity from the actor's messages collection. Give them oldest first: MLS moves forward one
   * commit at a time. An activity this device already applied (its own sends included) is ignored.
   */
  async receive(activity: ApObject): Promise<ReceiveResult> {
    return this.#store.exclusive(async () => {
      const activityId = idOf(activity);
      if (!activityId || !isHttpsUri(activityId)) return { kind: 'rejected', reason: 'activity has no https id' };
      if (await this.#store.hasSeen(activityId)) return { kind: 'ignored', reason: 'already applied' };
      const result = await this.#receive(activity);
      if (result.kind !== 'rejected') await this.#store.markSeen(activityId);
      return result;
    });
  }

  async #receive(activity: ApObject): Promise<ReceiveResult> {
    if (!typesOf(activity).includes('Create')) return { kind: 'ignored', reason: 'not a Create' };
    const sender = idOf(activity.actor);
    if (!sender || !isHttpsUri(sender)) return { kind: 'rejected', reason: 'actor is not an https URI' };
    const object = activity.object;
    if (!object || typeof object !== 'object') return { kind: 'ignored', reason: 'object not embedded' };
    const type = mlsTypeOf(object);
    if (!type || type === 'KeyPackage' || type === 'GroupInfo')
      return { kind: 'ignored', reason: `nothing to apply in ${type}` };
    const attributedTo = idOf((object as ApObject).attributedTo);
    if (attributedTo !== null && attributedTo !== sender)
      return { kind: 'rejected', reason: 'object attributed to someone else' };

    let message: MLSMessage;
    try {
      message = fromApObject(object, type);
    } catch (e) {
      return { kind: 'rejected', reason: (e as Error).message };
    }
    const conversationHint = idOf((object as ApObject).conversation);
    try {
      if (message.wireformat === 'mls_welcome')
        return await this.#receiveWelcome(sender, message.welcome, conversationHint);
      if (message.wireformat === 'mls_private_message')
        return await this.#receivePrivate(sender, message.privateMessage);
      if (message.wireformat === 'mls_public_message') return await this.#receivePublic(sender, message.publicMessage);
    } catch (e) {
      return { kind: 'rejected', reason: (e as Error).message };
    }
    return { kind: 'ignored', reason: `nothing to apply in ${message.wireformat}` };
  }

  async #receiveWelcome(
    sender: string,
    welcome: Extract<MLSMessage, { wireformat: 'mls_welcome' }>['welcome'],
    conversationHint: string | null
  ): Promise<ReceiveResult> {
    const keyPackages = await this.#store.listKeyPackages();
    const wanted = new Set(welcome.secrets.map(s => bytesToBase64Url(s.newMember)));
    const mine = keyPackages.find(k => wanted.has(k.ref));
    if (!mine) return { kind: 'ignored', reason: 'Welcome is for another device' };
    const decoded = fromApObject(
      { type: ['Object', 'KeyPackage'], mediaType: 'message/mls', content: bytesToBase64(mine.publicPackage) },
      'KeyPackage'
    );
    if (decoded.wireformat !== 'mls_key_package') throw new MlsClientError('stored KeyPackage is unreadable');

    const state = await joinGroup(welcome, decoded.keyPackage, mine.privatePackage, emptyPskIndex, this.#impl);
    const members = membersOf(state); // throws if any member's identity is not an actor URI
    if (!members.includes(sender)) throw new MlsClientError('Welcome sender is not in the conversation');
    if (!members.includes(this.actor)) throw new MlsClientError('Welcome does not add this actor');

    const groupId = bytesToBase64Url(state.groupContext.groupId);
    // Joining a group this device is already in would fork it: keep the state it has.
    if (await this.#store.getGroup(groupId)) return { kind: 'ignored', reason: 'already in this conversation' };
    const conversation =
      conversationHint && (isHttpsUri(conversationHint) || conversationHint.startsWith('urn:'))
        ? conversationHint
        : `urn:mls:group:${groupId}`;
    await this.#save(groupId, conversation, state);

    // A KeyPackage is for one use: withdraw it and publish a fresh one so others can still reach this device.
    const followUp: ApObject[] = [];
    if (mine.consumedAt === undefined) {
      await this.#store.putKeyPackage({ ...mine, consumedAt: this.#now() });
      if (mine.objectUri) followUp.push(keyPackageDelete(this.actor, mine.objectUri));
      followUp.push((await this.#publishNewKeyPackage()).activity);
    }
    return { kind: 'joined', conversation, groupId, sender, members, followUp };
  }

  async #receivePrivate(
    sender: string,
    pm: Extract<MLSMessage, { wireformat: 'mls_private_message' }>['privateMessage']
  ): Promise<ReceiveResult> {
    const groupId = bytesToBase64Url(pm.groupId);
    const group = await this.#store.getGroup(groupId);
    if (!group) return { kind: 'ignored', reason: 'not in this conversation' };
    const state = this.#load(group);

    // Who sent it, from MLS's own sender data, before applying it.
    const epoch = state.groupContext.epoch;
    const receiver =
      pm.epoch === epoch ? { secret: state.keySchedule.senderDataSecret, tree: state.ratchetTree } : null;
    const historical = receiver ? null : state.historicalReceiverData.get(pm.epoch);
    const secret = receiver?.secret ?? historical?.senderDataSecret;
    const tree = receiver?.tree ?? historical?.ratchetTree;
    if (!secret || !tree) return { kind: 'rejected', reason: 'message is for an epoch this device does not have' };
    const senderData = await decryptSenderData(pm, secret, this.#impl);
    if (!senderData) return { kind: 'rejected', reason: 'sender data does not decrypt' };
    const leafSender = identityOf(getCredentialFromLeafIndex(tree, toLeafIndex(senderData.leafIndex)));
    if (leafSender !== sender) return { kind: 'rejected', reason: 'MLS sender is not the activity actor' };

    // This device's own message, read back from the messages collection: MLS does not let a sender decrypt
    // what it sent, and the state already has it.
    if (sender === this.actor && senderData.leafIndex === state.privatePath.leafIndex) {
      return { kind: 'ignored', reason: 'sent by this device' };
    }
    const result = await processPrivateMessage(state, pm, emptyPskIndex, this.#impl);
    if (result.kind === 'applicationMessage') {
      const activity = decodePlaintext(sender, result.message);
      await this.#save(groupId, group.conversation, result.newState);
      result.consumed.forEach(zeroOutUint8Array);
      return { kind: 'message', conversation: group.conversation, groupId, sender, activity };
    }
    const saved = await this.#save(groupId, group.conversation, result.newState);
    result.consumed.forEach(zeroOutUint8Array);
    const removed = result.newState.groupActiveState.kind === 'removedFromGroup';
    const { added, left } = diffMembers(group.members, saved.members);
    return {
      kind: 'updated',
      conversation: group.conversation,
      groupId,
      sender,
      members: saved.members,
      added,
      left,
      removed
    };
  }

  async #receivePublic(
    sender: string,
    pm: Extract<MLSMessage, { wireformat: 'mls_public_message' }>['publicMessage']
  ): Promise<ReceiveResult> {
    const groupId = bytesToBase64Url(pm.content.groupId);
    const group = await this.#store.getGroup(groupId);
    if (!group) return { kind: 'ignored', reason: 'not in this conversation' };
    const state = this.#load(group);
    const from = pm.content.sender;
    if (from.senderType !== 'member') return { kind: 'rejected', reason: 'only members may commit here' };
    const leafSender = identityOf(getCredentialFromLeafIndex(state.ratchetTree, toLeafIndex(from.leafIndex)));
    if (leafSender !== sender) return { kind: 'rejected', reason: 'MLS sender is not the activity actor' };
    const result = await processPublicMessage(state, pm, emptyPskIndex, this.#impl);
    const saved = await this.#save(groupId, group.conversation, result.newState);
    result.consumed.forEach(zeroOutUint8Array);
    const removed = result.newState.groupActiveState.kind === 'removedFromGroup';
    const { added, left } = diffMembers(group.members, saved.members);
    return {
      kind: 'updated',
      conversation: group.conversation,
      groupId,
      sender,
      members: saved.members,
      added,
      left,
      removed
    };
  }
}
