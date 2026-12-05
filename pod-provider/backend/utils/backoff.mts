/**
 * Exponential backoff with full jitter + lightweight circuit breaker.
 *
 * Backoff strategy: "Full Jitter"
 *   sleep = random(0, min(cap, base * 2^attempt))
 *   Reference: https://aws.amazon.com/blogs/architecture/exponential-backoff-and-jitter/
 *
 * Circuit breaker: three-state finite automaton
 *   CLOSED    → normal operation
 *   OPEN      → fast-fail after failureThreshold consecutive failures
 *   HALF_OPEN → probe after resetTimeoutMs; success closes, failure re-opens
 */

const DEFAULT_BASE_DELAY_MS = 50;
const DEFAULT_MAX_DELAY_MS = 2000;
const DEFAULT_MAX_RETRIES = 3;

// ─── Backoff ──────────────────────────────────────────────────────────────────

function sleep(ms: number): Promise<void> {
  return new Promise(resolve => setTimeout(resolve, ms));
}

/**
 * Full jitter delay for the given attempt index.
 *
 * @param attempt - Zero-based attempt index
 * @param base    - Base delay in ms
 * @param cap     - Maximum delay cap in ms
 * @returns Delay in ms
 */
export function jitteredDelay(attempt: number, base: number = DEFAULT_BASE_DELAY_MS, cap: number = DEFAULT_MAX_DELAY_MS): number {
  const exponential = Math.min(cap, base * Math.pow(2, attempt));
  return Math.floor(Math.random() * exponential);
}

export interface RetryOptions {
  /** Maximum retry attempts (0 = no retries). Default 3. */
  maxRetries?: number | null;
  /** Base delay for backoff calculation. Default 50. */
  baseDelayMs?: number | null;
  /** Upper cap on any single delay. Default 2000. */
  maxDelayMs?: number | null;
  /** Hard deadline from now; aborts if exceeded. */
  deadlineMs?: number | null;
  /** Return false to stop retrying immediately. */
  retryIf?: ((error: unknown) => boolean) | null;
}

/**
 * Execute an async function with exponential backoff and full jitter.
 *
 * @param fn - The operation to retry
 */
export async function retryWithBackoff<T>(fn: () => Promise<T>, opts: RetryOptions = {}): Promise<T> {
  const maxRetries = opts.maxRetries ?? DEFAULT_MAX_RETRIES;
  const baseDelayMs = opts.baseDelayMs ?? DEFAULT_BASE_DELAY_MS;
  const maxDelayMs = opts.maxDelayMs ?? DEFAULT_MAX_DELAY_MS;
  const retryIf = opts.retryIf ?? (() => true);
  const deadlineMs = opts.deadlineMs != null ? Date.now() + opts.deadlineMs : Infinity;

  let lastErr: unknown;
  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    if (Date.now() > deadlineMs) {
      const deadlineError = new DeadlineExceededError('Retry deadline exceeded');
      deadlineError.cause = lastErr;
      throw deadlineError;
    }
    try {
      return await fn();
    } catch (err) {
      lastErr = err;
      const isLast = attempt === maxRetries;
      const shouldStop = !retryIf(err);
      if (isLast || shouldStop) throw err;
      const delay = jitteredDelay(attempt, baseDelayMs, maxDelayMs);
      await sleep(delay);
    }
  }
  throw lastErr; // unreachable, but keeps the type checker happy
}

// ─── Circuit breaker ─────────────────────────────────────────────────────────

export const CB_STATE = Object.freeze({ CLOSED: 'CLOSED', OPEN: 'OPEN', HALF_OPEN: 'HALF_OPEN' });

export type CircuitState = (typeof CB_STATE)[keyof typeof CB_STATE];

export interface CircuitBreakerOptions {
  /** Consecutive failures before opening. Default 5. */
  failureThreshold?: number | null;
  /** Time in OPEN state before probing. Default 30000. */
  resetTimeoutMs?: number | null;
  /** Identifier for logging. Default 'circuit'. */
  name?: string | null;
}

export class CircuitBreaker {
  failureThreshold: number;
  resetTimeoutMs: number;
  name: string;
  _state: CircuitState;
  _failures: number;
  _openedAt: number | null;

  constructor(opts: CircuitBreakerOptions = {}) {
    this.failureThreshold = opts.failureThreshold ?? 5;
    this.resetTimeoutMs = opts.resetTimeoutMs ?? 30_000;
    this.name = opts.name ?? 'circuit';
    this._state = CB_STATE.CLOSED;
    this._failures = 0;
    this._openedAt = null;
  }

  get state(): CircuitState {
    return this._state;
  }

  /** Returns true if the circuit is OPEN and the reset timeout has not elapsed. */
  isOpen(): boolean {
    if (this._state === CB_STATE.OPEN) {
      if (Date.now() - (this._openedAt as number) >= this.resetTimeoutMs) {
        this._state = CB_STATE.HALF_OPEN; // allow one probe
        return false;
      }
      return true;
    }
    return false;
  }

  _onSuccess(): void {
    this._failures = 0;
    this._state = CB_STATE.CLOSED;
  }

  _onFailure(): void {
    this._failures++;
    if (this._state === CB_STATE.HALF_OPEN || this._failures >= this.failureThreshold) {
      this._state = CB_STATE.OPEN;
      this._openedAt = Date.now();
    }
  }

  /**
   * Execute a function through the circuit breaker.
   * Throws CircuitOpenError immediately when the circuit is OPEN.
   */
  async execute<T>(fn: () => Promise<T>): Promise<T> {
    if (this.isOpen()) {
      throw new CircuitOpenError(`Circuit breaker '${this.name}' is OPEN — dependency unavailable`);
    }
    try {
      const result = await fn();
      this._onSuccess();
      return result;
    } catch (err) {
      if (err instanceof CircuitOpenError) throw err; // don't double-count
      this._onFailure();
      throw err;
    }
  }
}

// ─── Custom error types ───────────────────────────────────────────────────────

export class CircuitOpenError extends Error {
  constructor(message?: string) {
    super(message);
    this.name = 'CircuitOpenError';
  }
}

export class DeadlineExceededError extends Error {
  constructor(message?: string) {
    super(message);
    this.name = 'DeadlineExceededError';
  }
}
