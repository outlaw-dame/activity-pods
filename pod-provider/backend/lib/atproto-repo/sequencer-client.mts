/**
 * How a shard reaches the sequencer (Phase 3 contract §1, §2).
 *
 * The sequencer runs in the process that owns the shard named by ATPROTO_SEQUENCER_SHARD (default "0"); that process
 * registers `metadata.atprotoRepo.sequencer: true`. Other shards' drainers call it over Moleculer, by nodeID (as the
 * repo router does), with the `atproto-repo.sequencer*` actions; bodies travel as base64. No owner, or two, fails
 * closed with 503: the drainer keeps its rows and retries.
 *
 * Environment:
 *   ATPROTO_SEQUENCER                  `false` turns off the sequencer and every drainer (default on)
 *   ATPROTO_SEQUENCER_SHARD            the shard whose process owns the sequencer (default "0")
 *   ATPROTO_SEQUENCER_RETENTION_HOURS  frames kept (default 72)
 */
import { repoError } from './repo-paths.mts';
import { REPO_SERVICE_NAME } from './repo-router.mts';
import type { RepoCaller, RouterBroker } from './repo-router.mts';
import type { EventSequencer, FrameKind, SequenceEvent } from './sequencer.mts';

export interface SequencerConfig {
  enabled: boolean;
  shardId: string;
  retentionHours: number;
}

/** Read the sequencer's configuration; throws on a malformed one. */
export function readSequencerConfig(env: NodeJS.ProcessEnv = process.env): SequencerConfig {
  const flag = (env.ATPROTO_SEQUENCER || '').trim().toLowerCase();
  const enabled = !['false', '0', 'off', 'no'].includes(flag);
  const shardId = (env.ATPROTO_SEQUENCER_SHARD || '0').trim() || '0';
  const rawHours = (env.ATPROTO_SEQUENCER_RETENTION_HOURS || '').trim();
  const retentionHours = rawHours === '' ? 72 : Number(rawHours);
  if (!Number.isFinite(retentionHours) || retentionHours <= 0) {
    throw new Error('ATPROTO_SEQUENCER_RETENTION_HOURS must be a positive number');
  }
  return { enabled, shardId, retentionHours };
}

/** The nodeID of the process that owns the sequencer; throws 503 when none (or more than one) does. */
export function resolveSequencerNode(broker: RouterBroker, shardId: string): string {
  const owners = broker.registry
    .getServiceList({ onlyAvailable: true, withActions: false })
    .filter(
      svc =>
        svc.name === REPO_SERVICE_NAME &&
        svc.metadata?.atprotoRepo?.sequencer === true &&
        svc.metadata.atprotoRepo.shardId === shardId
    );
  if (owners.length !== 1) {
    throw repoError(
      owners.length === 0 ? 'The firehose sequencer is unavailable' : 'Firehose sequencer ownership is ambiguous',
      503,
      'SequencerUnavailable',
      { retryable: true, shardId }
    );
  }
  return (owners[0] as { nodeID: string }).nodeID;
}

/** An event as the `sequencerAppend` action takes it. */
export interface WireSequenceEvent {
  did: string;
  kind: FrameKind;
  rev?: string | null;
  commitCid?: string | null;
  eventId?: string | null;
  bodyBase64: string;
}

export function toWire(event: SequenceEvent): WireSequenceEvent {
  return {
    did: event.did,
    kind: event.kind,
    rev: event.rev ?? null,
    commitCid: event.commitCid ?? null,
    eventId: event.eventId ?? null,
    bodyBase64: Buffer.from(event.body).toString('base64')
  };
}

export function fromWire(event: WireSequenceEvent): SequenceEvent {
  if (!event || typeof event.bodyBase64 !== 'string') {
    throw repoError('Each event needs bodyBase64', 400, 'InvalidRequest');
  }
  return {
    did: event.did,
    kind: event.kind,
    rev: event.rev ?? null,
    commitCid: event.commitCid ?? null,
    eventId: event.eventId ?? null,
    body: new Uint8Array(Buffer.from(event.bodyBase64, 'base64'))
  };
}

/** The sequencer of another process (or of this one, through the broker), reached by nodeID. */
export class RemoteSequencer implements EventSequencer {
  private readonly broker: RouterBroker;
  private readonly caller: RepoCaller;
  private readonly shardId: string;

  constructor({ broker, caller, shardId }: { broker: RouterBroker; caller: RepoCaller; shardId: string }) {
    this.broker = broker;
    this.caller = caller;
    this.shardId = shardId;
  }

  private call<T>(action: string, params: Record<string, unknown>): Promise<T> {
    const nodeID = resolveSequencerNode(this.broker, this.shardId);
    return this.caller.call<T>(`${REPO_SERVICE_NAME}.${action}`, params, { nodeID });
  }

  async append(events: SequenceEvent[]): Promise<number[]> {
    const result = await this.call<{ seqs: number[] }>('sequencerAppend', { events: events.map(toWire) });
    return result.seqs;
  }

  async hasEvents(did: string): Promise<boolean> {
    return (await this.call<{ has: boolean }>('sequencerHasEvents', { did })).has;
  }

  async getMeta(key: string): Promise<string | null> {
    return (await this.call<{ value: string | null }>('sequencerMeta', { key })).value;
  }

  async setMeta(key: string, value: string): Promise<void> {
    await this.call('sequencerMeta', { key, value });
  }
}
