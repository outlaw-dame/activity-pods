/** What the Overview's System Health and Federation Status cards say about GET provider/status. */

type NetworkState = 'running' | 'stopped' | 'off';
export interface ProviderStatus {
  storage: boolean;
  cache: boolean;
  federation: {
    state: 'ready' | 'starting' | 'down';
    activitypub: NetworkState;
    atproto: NetworkState;
    deliveriesInProgress: number | null;
  };
}

type Tone = 'good' | 'bad' | 'neutral';
/** `label` and a text `value` are translation keys. */
export interface StatusRow {
  label: string;
  value: string | number;
  tone: Tone;
}
export interface StatusSummary {
  headline: string;
  tone: Tone;
  rows: StatusRow[];
}

const KEY = 'app.dashboard';

const partRow = (part: string, state: 'ok' | 'down' | 'starting'): StatusRow => ({
  label: `${KEY}.part.${part}`,
  value: `${KEY}.part_state.${state}`,
  tone: { ok: 'good', down: 'bad', starting: 'neutral' }[state] as Tone
});

export function healthSummary({ storage, cache, federation }: ProviderStatus): StatusSummary {
  const rows = [
    partRow('storage', storage ? 'ok' : 'down'),
    partRow('cache', cache ? 'ok' : 'down'),
    partRow('federation', { ready: 'ok', starting: 'starting', down: 'down' }[federation.state] as 'ok')
  ];
  if (rows.some(row => row.tone === 'bad')) return { headline: `${KEY}.health.attention`, tone: 'bad', rows };
  if (federation.state === 'starting') return { headline: `${KEY}.health.starting`, tone: 'neutral', rows };
  return { headline: `${KEY}.health.ok`, tone: 'good', rows };
}

const networkRow = (network: 'activitypub' | 'atproto', state: NetworkState): StatusRow => ({
  label: `${KEY}.network.${network}`,
  value: `${KEY}.network_state.${state}`,
  tone: { running: 'good', stopped: 'bad', off: 'neutral' }[state] as Tone
});

export function federationSummary({ federation }: ProviderStatus): StatusSummary {
  if (federation.state === 'starting') {
    return { headline: `${KEY}.federation_state.starting`, tone: 'neutral', rows: [] };
  }
  const { activitypub, atproto, deliveriesInProgress } = federation;
  const rows = [networkRow('activitypub', activitypub), networkRow('atproto', atproto)];
  if (deliveriesInProgress !== null) {
    rows.push({ label: `${KEY}.deliveries_in_progress`, value: deliveriesInProgress, tone: 'neutral' });
  }
  const states = [activitypub, atproto];
  if (!states.includes('running')) return { headline: `${KEY}.federation_state.off`, tone: 'bad', rows };
  // A network the provider turned off is a choice, and not a fault.
  if (states.includes('stopped')) return { headline: `${KEY}.federation_state.partial`, tone: 'bad', rows };
  return { headline: `${KEY}.federation_state.on`, tone: 'good', rows };
}
