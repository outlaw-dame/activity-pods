/**
 * This server's moderation, as the sidecar holds it: the servers it blocks or limits (its block lists and its own
 * domain rules), and the check every activity gets before it comes in.
 *
 * The sidecar applies both to what passes through it. The Pod provider asks it here for what doesn't: activities
 * delivered straight to a Pod, people someone here wants to follow, recipients, reads of other servers.
 *
 * The blocks are read every minute and the last answer is kept while the sidecar can't be reached, so an outage
 * neither lifts a block nor stops reads of other servers. Without SIDECAR_TOKEN there is no sidecar and nothing here
 * applies. Off switch: POD_SERVER_BLOCKS=false (read on every call).
 */
import { hostOf } from './domain-blocks.mts';
import { sidecarBaseUrl } from './sidecar-base-url.mts';

interface ListedServer {
  domain: string;
  /** That host alone, not its subdomains (shared hosting). */
  exact: boolean;
}

interface BlocksAnswer {
  rejected: string[];
  suspended: ListedServer[];
  limited: ListedServer[];
  allowed: string[];
}

export type ServerStanding = 'suspended' | 'limited' | null;
/** unavailable: nobody could say, so the sender should be asked to try again. */
export type InboundVerdict = { accepted: true } | { accepted: false; by: string } | { unavailable: true };

interface Logger {
  info?: (message: string, data?: unknown) => void;
  warn: (message: string, data?: unknown) => void;
  error: (message: string, data?: unknown) => void;
}

const REFRESH_MS = 60_000;
/** Until the first answer, when nothing is known yet. */
const FIRST_RETRY_MS = 5_000;
const READ_TIMEOUT_MS = 5_000;
/** A word with more than one meaning is judged by a model, which the sidecar gives up to 20 seconds. */
const SCREEN_TIMEOUT_MS = 25_000;
const SAID_EVERY_MS = 10 * 60_000;

const strings = (value: unknown): string[] =>
  (Array.isArray(value) ? value : []).filter((item): item is string => typeof item === 'string' && item.length > 0).map(item => item.toLowerCase());

const listed = (value: unknown): ListedServer[] =>
  (Array.isArray(value) ? value : []).flatMap(item => {
    const { domain, exact } = (item ?? {}) as { domain?: unknown; exact?: unknown };
    return typeof domain === 'string' && domain ? [{ domain: domain.toLowerCase(), exact: exact === true }] : [];
  });

/** The host and each parent domain with at least two labels. */
function suffixesOf(host: string): string[] {
  const labels = host.split('.');
  return labels.slice(0, -1).map((_, index) => labels.slice(index).join('.'));
}

/** What a check made elsewhere (in SQL) needs to tell who is on a blocked server, as standingOf does here. */
export type SuspendedServers = Pick<BlocksAnswer, 'rejected' | 'suspended' | 'allowed'>;

export function standingOf(host: string, blocks: SuspendedServers & { limited?: ListedServer[] }): ServerStanding {
  const suffixes = new Set(suffixesOf(host));
  // This server's own rules come before the allow list, which only corrects the block lists.
  if (blocks.rejected.some(domain => suffixes.has(domain))) return 'suspended';
  if (blocks.allowed.some(domain => suffixes.has(domain))) return null;
  const covers = ({ domain, exact }: ListedServer) => (exact ? domain === host : suffixes.has(domain));
  if (blocks.suspended.some(covers)) return 'suspended';
  return blocks.limited?.some(covers) ? 'limited' : null;
}

export class ServerBlocks {
  private blocks: BlocksAnswer | null = null;
  private readAt = Number.NEGATIVE_INFINITY;
  private reading: Promise<void> | null = null;
  private saidAt = Number.NEGATIVE_INFINITY;
  private readonly standings = new Map<string, ServerStanding>();

  private readonly options: {
    baseUrl: string;
    token: string;
    fetchImpl?: typeof fetch;
    now?: () => number;
    logger?: Logger;
  };

  constructor(options: { baseUrl: string; token: string; fetchImpl?: typeof fetch; now?: () => number; logger?: Logger }) {
    this.options = options;
  }

  get enabled(): boolean {
    return Boolean(this.options.token) && Boolean(this.options.baseUrl) && process.env.POD_SERVER_BLOCKS !== 'false';
  }

  private now(): number {
    return (this.options.now ?? Date.now)();
  }

  private request(path: string, timeoutMs: number, init: RequestInit = {}): Promise<Response> {
    return (this.options.fetchImpl ?? fetch)(`${this.options.baseUrl}${path}`, {
      ...init,
      headers: { ...(init.headers as Record<string, string>), authorization: `Bearer ${this.options.token}` },
      signal: AbortSignal.timeout(timeoutMs)
    });
  }

  private say(message: string, data: Record<string, unknown>): void {
    if (this.now() - this.saidAt < SAID_EVERY_MS) return;
    this.saidAt = this.now();
    (this.options.logger ?? console).error(message, data);
  }

  private async read(): Promise<void> {
    const response = await this.request('/internal/moderation/domain-blocks', READ_TIMEOUT_MS);
    if (!response.ok) throw new Error(`sidecar answered ${response.status}`);
    const body = (await response.json()) as { domains?: unknown; servers?: Record<string, unknown> };
    if (!Array.isArray(body?.domains)) throw new Error('sidecar answered without a list');
    this.blocks = body.servers
      ? {
          rejected: strings(body.servers.rejected),
          suspended: listed(body.servers.suspended),
          limited: listed(body.servers.limited),
          allowed: strings(body.servers.allowed)
        }
      : // A sidecar from before it told them apart.
        { rejected: strings(body.domains), suspended: [], limited: [], allowed: [] };
    this.standings.clear();
  }

  /** Reads the blocks when they are a minute old, or after a few seconds while there has been no answer yet. Waits only for the first answer. */
  private async fresh(): Promise<void> {
    if (this.now() - this.readAt >= (this.blocks ? REFRESH_MS : FIRST_RETRY_MS) && !this.reading) {
      this.reading = this.read()
        .catch(error =>
          this.say('[server-blocks] The servers this provider blocks could not be read', {
            error: (error as Error)?.message,
            kept: this.blocks ? 'the last answer' : 'none'
          })
        )
        .finally(() => {
          this.readAt = this.now();
          this.reading = null;
        });
    }
    if (!this.blocks && this.reading) await this.reading;
  }

  /** How this server treats the server of an address (an http(s) URI); null for any other, and for its own. */
  async standing(uri: unknown): Promise<ServerStanding> {
    const host = this.enabled ? hostOf(uri) : null;
    if (!host) return null;
    await this.fresh();
    if (!this.blocks) return null;
    const known = this.standings.get(host);
    if (known !== undefined) return known;
    const standing = standingOf(host, this.blocks);
    if (this.standings.size > 50_000) this.standings.clear();
    this.standings.set(host, standing);
    return standing;
  }

  async isSuspended(uri: unknown): Promise<boolean> {
    return (await this.standing(uri)) === 'suspended';
  }

  /** The blocked servers for a check made elsewhere; null when there are none. */
  async suspendedServers(): Promise<SuspendedServers | null> {
    if (!this.enabled) return null;
    await this.fresh();
    if (!this.blocks || this.blocks.rejected.length + this.blocks.suspended.length === 0) return null;
    const { rejected, suspended, allowed } = this.blocks;
    return { rejected, suspended, allowed };
  }

  /** Whether an activity another server delivered here itself may come in; who sent it is already verified. */
  async screen(activity: Record<string, unknown>, actorUri: string): Promise<InboundVerdict> {
    if (!this.enabled) return { accepted: true };
    if (await this.isSuspended(actorUri)) return { accepted: false, by: 'server-block' };
    let response: Response;
    try {
      response = await this.request('/internal/mrf/screen', SCREEN_TIMEOUT_MS, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ activity, actorUri })
      });
    } catch (error) {
      this.say('[server-blocks] An activity could not be checked, its sender is asked to try again', {
        error: (error as Error)?.message
      });
      return { unavailable: true };
    }
    if (response.status === 404) {
      // A sidecar without this check, or one that takes in no activities itself: server blocks still apply.
      this.say('[server-blocks] The sidecar has no check for activities delivered to a Pod', { status: 404 });
      return { accepted: true };
    }
    const answer = response.ok ? ((await response.json().catch(() => null)) as { accepted?: unknown; by?: unknown } | null) : null;
    if (typeof answer?.accepted !== 'boolean') {
      this.say('[server-blocks] An activity could not be checked, its sender is asked to try again', { status: response.status });
      return { unavailable: true };
    }
    return answer.accepted ? { accepted: true } : { accepted: false, by: String(answer.by ?? 'policy') };
  }
}

let shared: ServerBlocks | null = null;

/** One reader per process. */
export function serverBlocks(): ServerBlocks {
  shared ??= new ServerBlocks({
    baseUrl: sidecarBaseUrl(process.env, ['MRF_ADMIN_BASE_URL']),
    token: String(process.env.SIDECAR_TOKEN || '').trim()
  });
  return shared;
}

/** For tests. */
export function setServerBlocks(blocks: ServerBlocks | null): void {
  shared = blocks;
}
