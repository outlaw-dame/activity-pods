/**
 * Where a device keeps its MLS secrets: its KeyPackages' private keys and the state of each conversation. They
 * never leave the device; the Pod only ever sees public KeyPackages and ciphertext.
 *
 * MemoryMlsStore is for tests and short-lived sessions. IndexedDbMlsStore keeps the secrets in the browser across
 * reloads. Both run every change to a conversation one at a time (across tabs too, with the Web Locks API where
 * the browser has it), because two tabs applying the same MLS message would each move the group to a new epoch
 * and one of them would be lost.
 */
import type { PrivateKeyPackage } from 'ts-mls';

export interface StoredKeyPackage {
  /** The MLS KeyPackageRef, base64url: what a Welcome names to say which KeyPackage it is for. */
  ref: string;
  /** The public KeyPackage as encoded MLS bytes. */
  publicPackage: Uint8Array;
  privatePackage: PrivateKeyPackage;
  createdAt: number;
  /** The AP object the Pod made for it, once known: what a Delete names. */
  objectUri?: string;
  /** When a Welcome used it. Kept a while after, in case a second Welcome used it before it was withdrawn. */
  consumedAt?: number;
}

export interface StoredGroup {
  /** The MLS group id, base64url. */
  groupId: string;
  conversation: string;
  /** encodeGroupState of the group's ClientState. */
  state: Uint8Array;
  members: string[];
  createdAt: number;
  lastActivityAt: number;
}

export interface MlsStore {
  listKeyPackages(): Promise<StoredKeyPackage[]>;
  putKeyPackage(keyPackage: StoredKeyPackage): Promise<void>;
  deleteKeyPackage(ref: string): Promise<void>;
  getGroup(groupId: string): Promise<StoredGroup | undefined>;
  putGroup(group: StoredGroup): Promise<void>;
  listGroups(): Promise<StoredGroup[]>;
  /** Whether this device already applied the activity with this id. */
  hasSeen(activityId: string): Promise<boolean>;
  markSeen(activityId: string): Promise<void>;
  /** Runs fn with no other change to MLS state in between, in this tab or any other. */
  exclusive<T>(fn: () => Promise<T>): Promise<T>;
}

function chain() {
  let tail: Promise<unknown> = Promise.resolve();
  return <T>(fn: () => Promise<T>): Promise<T> => {
    const run = tail.then(fn, fn);
    tail = run.catch(() => undefined);
    return run;
  };
}

export class MemoryMlsStore implements MlsStore {
  #keyPackages = new Map<string, StoredKeyPackage>();
  #groups = new Map<string, StoredGroup>();
  #seen = new Set<string>();
  #queue = chain();

  async listKeyPackages() {
    return [...this.#keyPackages.values()];
  }
  async putKeyPackage(keyPackage: StoredKeyPackage) {
    this.#keyPackages.set(keyPackage.ref, keyPackage);
  }
  async deleteKeyPackage(ref: string) {
    this.#keyPackages.delete(ref);
  }
  async getGroup(groupId: string) {
    return this.#groups.get(groupId);
  }
  async putGroup(group: StoredGroup) {
    this.#groups.set(group.groupId, group);
  }
  async listGroups() {
    return [...this.#groups.values()];
  }
  async hasSeen(activityId: string) {
    return this.#seen.has(activityId);
  }
  async markSeen(activityId: string) {
    this.#seen.add(activityId);
  }
  exclusive<T>(fn: () => Promise<T>) {
    return this.#queue(fn);
  }
}

const STORES = ['keyPackages', 'groups', 'seen'] as const;

function request<T>(req: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

/** Browser storage, one database per actor so two accounts on one device never share keys. */
export class IndexedDbMlsStore implements MlsStore {
  #name: string;
  #db: Promise<IDBDatabase> | null = null;
  #queue = chain();

  constructor(actorUri: string) {
    this.#name = `activitypods-mls:${actorUri}`;
  }

  #open(): Promise<IDBDatabase> {
    if (!this.#db) {
      this.#db = new Promise((resolve, reject) => {
        const req = indexedDB.open(this.#name, 1);
        req.onupgradeneeded = () => {
          const db = req.result;
          if (!db.objectStoreNames.contains('keyPackages')) db.createObjectStore('keyPackages', { keyPath: 'ref' });
          if (!db.objectStoreNames.contains('groups')) db.createObjectStore('groups', { keyPath: 'groupId' });
          if (!db.objectStoreNames.contains('seen')) db.createObjectStore('seen');
        };
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error);
      });
    }
    return this.#db;
  }

  async #store(name: (typeof STORES)[number], mode: IDBTransactionMode) {
    return (await this.#open()).transaction(name, mode).objectStore(name);
  }

  async listKeyPackages() {
    return request<StoredKeyPackage[]>((await this.#store('keyPackages', 'readonly')).getAll());
  }
  async putKeyPackage(keyPackage: StoredKeyPackage) {
    await request((await this.#store('keyPackages', 'readwrite')).put(keyPackage));
  }
  async deleteKeyPackage(ref: string) {
    await request((await this.#store('keyPackages', 'readwrite')).delete(ref));
  }
  async getGroup(groupId: string) {
    return request<StoredGroup | undefined>((await this.#store('groups', 'readonly')).get(groupId));
  }
  async putGroup(group: StoredGroup) {
    await request((await this.#store('groups', 'readwrite')).put(group));
  }
  async listGroups() {
    return request<StoredGroup[]>((await this.#store('groups', 'readonly')).getAll());
  }
  async hasSeen(activityId: string) {
    return (await request((await this.#store('seen', 'readonly')).count(activityId))) > 0;
  }
  async markSeen(activityId: string) {
    await request((await this.#store('seen', 'readwrite')).put(Date.now(), activityId));
  }
  exclusive<T>(fn: () => Promise<T>): Promise<T> {
    const locks = (globalThis.navigator as Navigator | undefined)?.locks;
    if (locks) return locks.request(this.#name, () => fn()) as Promise<T>;
    return this.#queue(fn);
  }
}
