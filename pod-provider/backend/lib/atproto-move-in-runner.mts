/**
 * Moves an ATProto account from another server into a Pod here: https://atproto.com/guides/account-migration, seen from
 * the server that takes it in. services/core/atproto-move-in.service.mts keeps the state and talks to the outside.
 *
 * The phases of a move:
 *   copying     posts, app settings, pictures and videos are copied. The old account stays as it was.
 *   needs-code  all is here; the old server has to approve, with a code it mails to the person
 *   finishing   the change of the identity is signed: newer posts are fetched, the change is sent to the directory, the
 *               account goes live here, and the old one is turned off
 *   done
 *   stopped     the person called it off. It can be taken up again.
 *
 * Until the change is sent (in `finishing`), nothing about the person's account has changed anywhere. Every step can be
 * repeated, so a move that broke off goes on from the last thing it finished. The old account is turned off only when
 * no picture is left that could still be fetched from it.
 */
import type { PlcSignedOperation } from './atproto-signing-policy.mts';
import type { PlcLogState } from './atproto-plc-log.mts';

export type MoveInPhase = 'copying' | 'needs-code' | 'finishing' | 'done' | 'stopped';

/** Why a move waits or what it could not do. The page turns these into words. */
export type MoveInProblem =
  /** The sign-in at the old server has ended: the person signs in there again. */
  | 'sign-in-again'
  /** The person did not approve everything the move needs. */
  | 'permission-missing'
  | 'old-server-unavailable'
  | 'old-server-refused'
  | 'code-wrong'
  /** The identity was changed by someone else meanwhile: a new code is needed. */
  | 'identity-changed'
  | 'repository-unusable'
  | 'failed-here';

/** `gone`: the old server does not have it either. `refused`: this server does not take it. `later`: try again. */
export type MissingReason = 'gone' | 'refused' | 'later';

export interface MoveInState {
  canonicalAccountId: string;
  did: string;
  /** The account's name from now on, and its name at the old server. */
  handle: string;
  oldHandle: string;
  oldPdsUrl: string;
  phase: MoveInPhase;
  problem: MoveInProblem | null;
  /** Whether the old account has a mail address that works; null when the old server does not say. */
  emailConfirmed: boolean | null;
  /** The revision at the old server that was copied last, and how many records it had. */
  repo: { rev: string; records: number } | null;
  preferences: number | null;
  blobs: { total: number; missing: Record<string, MissingReason> } | null;
  codeRequestedAt: string | null;
  oldAccountOff: boolean;
  startedAt: string;
  updatedAt: string;
  finishedAt: string | null;
}

/** An error of a step, with what it means for the move. */
export class MoveInError extends Error {
  problem: MoveInProblem;
  /** Worth trying again by itself later. */
  transient: boolean;
  /** This server is only busy: the same step again after this long. */
  againInMs: number | null;

  constructor(
    problem: MoveInProblem,
    message: string,
    { transient = false, againInMs = null }: { transient?: boolean; againInMs?: number | null } = {}
  ) {
    super(message);
    this.name = 'MoveInError';
    this.problem = problem;
    this.transient = transient;
    this.againInMs = againInMs;
  }
}

/** The PLC fields a server is asked to sign. */
export interface PlcCredentials {
  rotationKeys: string[];
  alsoKnownAs: string[];
  verificationMethods: Record<string, string>;
  services: Record<string, { type: string; endpoint: string }>;
}

/** The keys an identity has from its old server: what is left of an identity without them is the person's own. */
export interface OldServerKeys {
  rotationKeys: string[];
  /** The names of its keys for signing and the like (`atproto`, `atproto_kem`). */
  verificationMethods: string[];
}

/** The old server, as the account. Errors are MoveInErrors. */
export interface OldServer {
  latestRev(): Promise<string>;
  repo(): Promise<AsyncIterable<Uint8Array>>;
  preferences(): Promise<unknown[]>;
  /** Null when the old server does not have the blob. */
  blob(cid: string): Promise<{ body: NodeJS.ReadableStream; mimeType: string } | null>;
  /** The keys the old server itself gives this account. */
  ownKeys(): Promise<OldServerKeys>;
  requestCode(): Promise<void>;
  signOperation(code: string, credentials: PlcCredentials): Promise<unknown>;
  isActive(): Promise<boolean>;
  turnOff(): Promise<void>;
}

/** This server's side. */
export interface NewServer {
  importRepo(did: string, car: AsyncIterable<Uint8Array>, signingKey: string | undefined): Promise<{ records: number }>;
  /** One page of the blobs the records name. */
  recordBlobs(
    did: string,
    cursor?: string
  ): Promise<{ blobs: { cid: string; recordUris: string[] }[]; cursor?: string }>;
  /** Tell the blob store who names which blob; answers the ones it lacks. */
  linkBlobs(did: string, blobs: { cid: string; recordUris: string[] }[]): Promise<string[]>;
  /** False when this server does not take the blob, whenever it is sent. */
  putBlob(did: string, cid: string, blob: { body: NodeJS.ReadableStream; mimeType: string }): Promise<boolean>;
  putPreferences(did: string, preferences: unknown[]): Promise<number>;
  identity(did: string): Promise<PlcLogState>;
  recommendedCredentials(state: MoveInState): Promise<PlcCredentials>;
  /** False when the change was refused for good. */
  submitOperation(state: MoveInState, operation: PlcSignedOperation): Promise<boolean>;
  /** Make the account live here. False while the directory does not name this server yet. */
  complete(state: MoveInState): Promise<boolean>;
  /** Pictures that were missing when the account went live are here now. */
  mediaArrived(state: MoveInState): Promise<void>;
}

/** Where the state of one move is kept. */
export interface MoveInRecord {
  save(state: MoveInState): Promise<void>;
  /** The signed change of the identity, kept (encrypted) from the code until the directory has it. */
  saveOperation(operation: PlcSignedOperation | null): Promise<void>;
  loadOperation(): Promise<PlcSignedOperation | null>;
}

export interface MoveInRunnerDeps {
  state: MoveInState;
  oldServer: OldServer;
  newServer: NewServer;
  record: MoveInRecord;
  /** Throws when this process may no longer work on the move. */
  checkLease?: () => void;
  now?: () => number;
  wait?: (ms: number) => Promise<void>;
  blobConcurrency?: number;
}

const COMPLETE_ATTEMPTS = 6;
/** How often a repository waits for its turn, before the move is left for later. */
const REPO_TURNS = 60;

/**
 * What the identity should say once the account lives here: this server's keys, name and address. Keys the person added
 * themselves stay, ahead of ours as recovery keys are; the old server's go. So do other names (a website, say) and
 * other services and keys of the account's, such as a labeler's.
 */
export function credentialsForMove(
  current: PlcSignedOperation,
  ours: PlcCredentials,
  old: OldServerKeys
): PlcCredentials {
  const own = current.rotationKeys.filter(key => !old.rotationKeys.includes(key) && !ours.rotationKeys.includes(key));
  const without = <T,>(entries: Record<string, T>, names: readonly string[]): Record<string, T> =>
    Object.fromEntries(Object.entries(entries).filter(([key]) => !names.includes(key)));
  const otherServices = without(current.services as PlcCredentials['services'], ['atproto_pds']);
  const otherKeys = without(current.verificationMethods as Record<string, string>, [
    'atproto',
    ...old.verificationMethods
  ]);
  return {
    rotationKeys: [...own, ...ours.rotationKeys],
    alsoKnownAs: [...ours.alsoKnownAs, ...current.alsoKnownAs.filter(name => !name.startsWith('at://'))],
    verificationMethods: { ...otherKeys, ...ours.verificationMethods },
    services: { ...otherServices, ...ours.services }
  };
}

const sameJson = (a: unknown, b: unknown): boolean => JSON.stringify(sorted(a)) === JSON.stringify(sorted(b));
function sorted(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sorted);
  if (!value || typeof value !== 'object') return value;
  return Object.fromEntries(
    Object.entries(value)
      .sort(([a], [b]) => (a < b ? -1 : 1))
      .map(([k, v]) => [k, sorted(v)])
  );
}

/** The old server signs what it is asked to, or nothing is sent: this change decides who holds the account. */
export function checkSignedOperation(signed: unknown, asked: PlcCredentials, prev: string): PlcSignedOperation {
  const op = signed as (PlcSignedOperation & { type?: unknown }) | null;
  const same =
    op !== null &&
    typeof op === 'object' &&
    op.type === 'plc_operation' &&
    op.prev === prev &&
    typeof op.sig === 'string' &&
    sameJson(op.rotationKeys, asked.rotationKeys) &&
    sameJson(op.alsoKnownAs, asked.alsoKnownAs) &&
    sameJson(op.verificationMethods, asked.verificationMethods) &&
    sameJson(op.services, asked.services);
  if (!same) throw new MoveInError('old-server-refused', 'The old server signed something else than it was asked to');
  return op;
}

export class MoveInRunner {
  private readonly deps: MoveInRunnerDeps;
  readonly state: MoveInState;

  constructor(deps: MoveInRunnerDeps) {
    this.deps = deps;
    this.state = deps.state;
  }

  /** Go on with whatever the move can do without the person. Problems are kept in the state, not thrown. */
  async run(): Promise<MoveInState> {
    const { state } = this;
    try {
      if (state.phase === 'copying') await this.copy();
      if (state.phase === 'finishing') await this.finish();
      if (state.phase === 'done') await this.afterwards();
      if (state.problem) await this.update({ problem: null });
    } catch (error) {
      const known = error instanceof MoveInError ? error : null;
      await this.update({ problem: known?.problem ?? 'failed-here' });
      if (!known) throw error;
    }
    return state;
  }

  /** Have the old server mail its code. */
  async requestCode(): Promise<void> {
    this.requirePhase('needs-code');
    await this.deps.oldServer.requestCode();
    await this.update({ codeRequestedAt: this.time(), problem: null });
  }

  /**
   * The person's code: the old server signs the change with it. It is used at once, since it lasts only minutes; the
   * signed change waits until the newest posts are here (`run`).
   */
  async useCode(code: string): Promise<void> {
    this.requirePhase('needs-code');
    const { oldServer, newServer, record } = this.deps;
    const identity = await newServer.identity(this.state.did);
    const oldKeys = await oldServer.ownKeys();
    // Without the old server's own keys, a key the person added can't be told from them, and would be lost.
    if (oldKeys.rotationKeys.length === 0)
      throw new MoveInError('old-server-refused', 'The old server does not name its keys');
    const ours = await newServer.recommendedCredentials(this.state);
    const asked = credentialsForMove(identity.operation, ours, oldKeys);
    const signed = await oldServer.signOperation(code, asked);
    await record.saveOperation(checkSignedOperation(signed, asked, identity.cid));
    await this.update({ phase: 'finishing', problem: null });
  }

  /** Call the move off. Once the change of the identity may have been sent, there is no way back from here. */
  async stop(): Promise<void> {
    this.requirePhase('copying', 'needs-code');
    await this.update({ phase: 'stopped', problem: null });
  }

  private async copy(): Promise<void> {
    await this.copyRepo();
    if (this.state.preferences === null) {
      let count = 0;
      try {
        count = await this.deps.newServer.putPreferences(this.state.did, await this.deps.oldServer.preferences());
      } catch (error) {
        // App settings are nice to have: only a sign-in that ended or a pause of the old server is worth waiting for.
        if (error instanceof MoveInError && (error.transient || error.problem === 'sign-in-again')) throw error;
      }
      await this.update({ preferences: count });
    }
    await this.copyBlobs();
    // Once more for those that failed: whatever is missing when the account goes live is missing from its profile.
    if (this.waitingFor('later')) await this.copyBlobs();
    await this.update({ phase: 'needs-code' });
  }

  /** Copy the repository unless this very revision is here already. Answers whether it was copied. */
  private async copyRepo(): Promise<boolean> {
    const { oldServer, newServer } = this.deps;
    const { did, repo } = this.state;
    const rev = await oldServer.latestRev();
    if (repo?.rev === rev) return false;
    this.deps.checkLease?.();
    const identity = await newServer.identity(did);
    const { records } = await this.importRepo(identity.operation.verificationMethods.atproto);
    // Posts written during the download may be in it already: then the next look copies it once more, never too little.
    await this.update({ repo: { rev, records } });
    return true;
  }

  private async importRepo(signingKey: string | undefined): Promise<{ records: number }> {
    const { oldServer, newServer } = this.deps;
    for (let turn = 1; ; turn += 1) {
      this.deps.checkLease?.();
      const car = await oldServer.repo();
      try {
        return await newServer.importRepo(this.state.did, car, signingKey);
      } catch (error) {
        // Nothing of the download is kept open while waiting.
        (car as { destroy?: () => void }).destroy?.();
        const againInMs = error instanceof MoveInError ? error.againInMs : null;
        if (againInMs === null || turn >= REPO_TURNS) throw error;
        await this.pause(againInMs);
      }
    }
  }

  private pause(ms: number): Promise<void> {
    return (this.deps.wait ?? (time => new Promise<void>(resolve => setTimeout(resolve, time))))(ms);
  }

  private async copyBlobs(): Promise<void> {
    const { oldServer, newServer } = this.deps;
    const { did } = this.state;
    const missing: Record<string, MissingReason> = {};
    let total = 0;
    let cursor: string | undefined;
    do {
      this.deps.checkLease?.();
      const page = await newServer.recordBlobs(did, cursor);
      total += page.blobs.length;
      const queue = page.blobs.length > 0 ? await newServer.linkBlobs(did, page.blobs) : [];
      const worker = async () => {
        for (let cid = queue.shift(); cid !== undefined; cid = queue.shift()) {
          this.deps.checkLease?.();
          const reason = await this.copyBlob(oldServer, newServer, cid);
          if (reason) missing[cid] = reason;
        }
      };
      await Promise.all(Array.from({ length: this.deps.blobConcurrency ?? 8 }, worker));
      await this.update({ blobs: { total, missing: { ...missing } } });
      cursor = page.cursor;
    } while (cursor);
  }

  private async copyBlob(oldServer: OldServer, newServer: NewServer, cid: string): Promise<MissingReason | null> {
    try {
      const blob = await oldServer.blob(cid);
      if (!blob) return 'gone';
      return (await newServer.putBlob(this.state.did, cid, blob)) ? null : 'refused';
    } catch {
      // One picture must not stop the move; it is tried again later.
      return 'later';
    }
  }

  private async finish(): Promise<void> {
    const { newServer, record } = this.deps;
    const operation = await record.loadOperation();
    if (operation) {
      const identity = await newServer.identity(this.state.did);
      const sent = identity.valid.some(({ operation: known }) => sameJson(known, operation));
      if (!sent) {
        if (operation.prev !== identity.cid) return this.backToCode();
        // What was posted since the copy. After the change, the old server's copy no longer counts.
        if (await this.copyRepo()) await this.copyBlobs();
        this.deps.checkLease?.();
        if (!(await newServer.submitOperation(this.state, operation))) return this.backToCode();
      }
    }
    for (let attempt = 1; ; attempt += 1) {
      if (await newServer.complete(this.state)) break;
      if (!operation) return this.backToCode();
      if (attempt === COMPLETE_ATTEMPTS) {
        throw new MoveInError('failed-here', 'The directory does not show the change yet', { transient: true });
      }
      await this.pause(1000 * 2 ** (attempt - 1));
    }
    await this.update({ phase: 'done', finishedAt: this.time() });
    await record.saveOperation(null);
  }

  private async backToCode(): Promise<void> {
    await this.deps.record.saveOperation(null);
    await this.update({ phase: 'needs-code', codeRequestedAt: null });
    throw new MoveInError('identity-changed', 'The change of the identity was not made: a new code is needed');
  }

  /** The account lives here now: fetch what is still missing, then turn the old account off. */
  private async afterwards(): Promise<void> {
    if (this.state.oldAccountOff) return;
    if (this.waitingFor('later')) {
      const before = Object.keys(this.state.blobs?.missing ?? {}).length;
      await this.copyBlobs();
      // The fediverse profile was made without them.
      if (Object.keys(this.state.blobs?.missing ?? {}).length < before)
        await this.deps.newServer.mediaArrived(this.state);
    }
    if (this.waitingFor('later') || this.waitingFor('refused')) return;
    await this.turnOffOldAccount();
  }

  /** Turn the old account off, also when the person decides to do without what is still missing. */
  async turnOffOldAccount(): Promise<void> {
    this.requirePhase('done');
    const { oldServer } = this.deps;
    if (await oldServer.isActive()) await oldServer.turnOff();
    await this.update({ oldAccountOff: true });
  }

  private waitingFor(reason: MissingReason): boolean {
    return Object.values(this.state.blobs?.missing ?? {}).includes(reason);
  }

  private requirePhase(...phases: MoveInPhase[]): void {
    if (!phases.includes(this.state.phase)) {
      throw new MoveInError('failed-here', `Not possible while the move is ${this.state.phase}`);
    }
  }

  private time(): string {
    return new Date((this.deps.now ?? Date.now)()).toISOString();
  }

  private async update(change: Partial<MoveInState>): Promise<void> {
    Object.assign(this.state, change, { updatedAt: this.time() });
    await this.deps.record.save(this.state);
  }
}
