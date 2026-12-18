/** How remote ActivityPub delivery runs: SemApps' own queue (native) or the sidecar (external). */
export type RemoteDeliveryMode = 'native' | 'external';

/** The settings resolvePhase6ObservationConfig reads; each may be missing or come straight from the environment. */
export interface Phase6ObservationConfigInput {
  remoteDeliveryMode?: unknown;
  sidecarObservationWebhookUrl?: unknown;
  sidecarToken?: unknown;
  observationWebhookRetries?: unknown;
  observationWebhookTimeoutMs?: unknown;
}

/** The observation settings resolvePhase6ObservationConfig answers. */
export interface Phase6ObservationConfig {
  remoteDeliveryMode: RemoteDeliveryMode;
  sidecarObservationWebhookUrl: unknown;
  sidecarToken: unknown;
  observationWebhookRetries: number;
  observationWebhookTimeoutMs: number;
}

const REMOTE_DELIVERY_MODES = new Set<string>(['native', 'external']);

export function normalizeRemoteDeliveryMode(value: unknown): RemoteDeliveryMode {
  const normalized = value === undefined || value === null ? 'native' : String(value).trim().toLowerCase();
  if (!REMOTE_DELIVERY_MODES.has(normalized)) {
    throw new Error(`Unsupported ActivityPub remote delivery mode '${value}'. Expected native or external.`);
  }
  return normalized as RemoteDeliveryMode;
}

export function parseExactHttpUrl(value: unknown, label: string): string {
  if (typeof value !== 'string' || value.length === 0 || value !== value.trim() || value.includes('#')) {
    throw new Error(`${label} must be an exact credential-free HTTP(S) URL without fragments or whitespace padding`);
  }
  try {
    const parsed = new URL(value);
    if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) throw new Error('unsafe');
    return parsed.toString();
  } catch {
    throw new Error(`${label} must be an exact credential-free HTTP(S) URL without fragments or whitespace padding`);
  }
}

export function parseInteger(
  value: unknown,
  fallback: number,
  { label, min, max }: { label: string; min: number; max: number }
): number {
  if (value === undefined || value === null || value === '') return fallback;
  if (typeof value === 'string' && !/^[1-9]\d*$/u.test(value)) {
    throw new Error(`${label} must be an integer between ${min} and ${max}`);
  }
  const parsed = typeof value === 'number' ? value : Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < min || parsed > max) {
    throw new Error(`${label} must be an integer between ${min} and ${max}`);
  }
  return parsed;
}

export function resolvePhase6ObservationConfig({
  remoteDeliveryMode,
  sidecarObservationWebhookUrl,
  sidecarToken,
  observationWebhookRetries,
  observationWebhookTimeoutMs
}: Phase6ObservationConfigInput = {}): Phase6ObservationConfig {
  const mode = normalizeRemoteDeliveryMode(remoteDeliveryMode);

  // External authority never invokes the native rollback observation transport.
  // Keep stale observation-only settings completely outside the external
  // authorization/startup boundary rather than coupling the two authorities.
  if (mode === 'external') {
    return {
      remoteDeliveryMode: mode,
      sidecarObservationWebhookUrl,
      sidecarToken,
      observationWebhookRetries: 3,
      observationWebhookTimeoutMs: 5000
    };
  }

  const retries = parseInteger(observationWebhookRetries, 3, {
    label: 'ActivityPub observation webhook retries',
    min: 1,
    max: 20
  });
  const timeoutMs = parseInteger(observationWebhookTimeoutMs, 5000, {
    label: 'ActivityPub observation webhook timeout',
    min: 100,
    max: 60000
  });
  const url = parseExactHttpUrl(sidecarObservationWebhookUrl, 'ActivityPub native observation webhook URL');
  if (typeof sidecarToken !== 'string' || sidecarToken.length === 0 || sidecarToken !== sidecarToken.trim()) {
    throw new Error('ActivityPub native observation requires a nonblank unpadded SIDECAR_TOKEN');
  }

  return {
    remoteDeliveryMode: mode,
    sidecarObservationWebhookUrl: url,
    sidecarToken,
    observationWebhookRetries: retries,
    observationWebhookTimeoutMs: timeoutMs
  };
}
