'use strict';

const fs = require('fs');
const path = require('path');
const {
  assertUsableRecord,
  boundedMap,
  chunk,
  createBenchmarkUsername,
  isUsernameNotAllowed,
  normalizeRunId,
  positiveInteger,
  provisionActors,
  readExistingManifest,
  signupWithCandidateRetries
} = require('../scripts/apdm-phase8-real-measure.ts');

const RUNNER_SOURCE = fs.readFileSync(path.join(__dirname, '../scripts/apdm-phase8-real-measure.ts'), 'utf8');

describe('APDM Phase 8 real measurement runner', () => {
  test('normalizes run IDs into bounded signup-safe prefixes', () => {
    expect(normalizeRunId('31834711667-2')).toMatch(/^p8[a-z0-9]+$/u);
    expect(normalizeRunId('31834711667-2').length).toBeLessThanOrEqual(12);
  });

  test('generates bounded distinct moderation-safe benchmark username candidates', () => {
    const first = createBenchmarkUsername({ runId: '31834711667-2', role: 'recipient', index: 7, attempt: 0 });
    const second = createBenchmarkUsername({ runId: '31834711667-2', role: 'recipient', index: 7, attempt: 1 });
    const otherRecipient = createBenchmarkUsername({ runId: '31834711667-2', role: 'recipient', index: 8, attempt: 0 });
    const sender = createBenchmarkUsername({ runId: '31834711667-2', role: 'sender' });

    expect(first).toMatch(/^p8mr[0-9]{16}$/u);
    expect(sender).toMatch(/^p8ms[0-9]{16}$/u);
    expect(first).not.toBe(second);
    expect(first).not.toBe(otherRecipient);
  });

  test('recognizes only the normal username-moderation rejection as candidate-regenerable', () => {
    const moderationError = Object.assign(new Error('username is not available'), {
      status: 422,
      body: { type: 'USERNAME_NOT_ALLOWED' }
    });
    const other422 = Object.assign(new Error('other validation'), { status: 422, body: { type: 'OTHER' } });

    expect(isUsernameNotAllowed(moderationError)).toBe(true);
    expect(isUsernameNotAllowed(other422)).toBe(false);
  });

  test('regenerates a fresh username after deterministic pre-commit moderation rejection', async () => {
    const attempted: string[] = [];
    const signupFn = async (_baseUrl: string, username: string) => {
      attempted.push(username);
      if (attempted.length === 1) {
        throw Object.assign(new Error('This username is not available.'), {
          status: 422,
          body: { type: 'USERNAME_NOT_ALLOWED' }
        });
      }
      return { username, webId: `http://localhost:3000/${username}` };
    };

    await expect(
      signupWithCandidateRetries({
        baseUrl: 'http://localhost:3000',
        password: 'unused',
        runId: 'run-1',
        role: 'recipient',
        index: 7,
        maxAttempts: 3,
        signupFn
      })
    ).resolves.toMatchObject({ webId: expect.stringContaining('http://localhost:3000/') });

    expect(attempted).toHaveLength(2);
    expect(attempted[0]).not.toBe(attempted[1]);
  });

  test('does not regenerate after an ambiguous non-idempotent signup result', async () => {
    const signupFn = jest.fn(async () => {
      throw Object.assign(new Error('socket timed out after account may have committed'), { ambiguous: true });
    });

    await expect(
      signupWithCandidateRetries({
        baseUrl: 'http://localhost:3000',
        password: 'unused',
        runId: 'run-1',
        role: 'recipient',
        index: 7,
        maxAttempts: 3,
        signupFn
      })
    ).rejects.toThrow('socket timed out');
    expect(signupFn).toHaveBeenCalledTimes(1);
  });

  test('signup implementation uses one non-replayable request with a convergence-safe deadline', () => {
    expect(RUNNER_SOURCE).toContain('async function requestJsonOnce');
    expect(RUNNER_SOURCE).toContain('const body = await requestJsonOnce');
    expect(RUNNER_SOURCE).not.toContain('requestJsonWithRetry');
    expect(RUNNER_SOURCE).toContain('const DEFAULT_SIGNUP_TIMEOUT_MS = 900_000;');
    expect(RUNNER_SOURCE).toContain('process.env.APDM_P8_SIGNUP_TIMEOUT_MS');
    expect(RUNNER_SOURCE).toContain('{ timeoutMs: signupTimeoutMs }');
  });

  test('does not regenerate on unrelated signup failures', async () => {
    const signupFn = jest.fn(async () => {
      throw Object.assign(new Error('email rejected'), { status: 422, body: { type: 'EMAIL_INVALID' } });
    });

    await expect(
      signupWithCandidateRetries({
        baseUrl: 'http://localhost:3000',
        password: 'unused',
        runId: 'run-1',
        role: 'recipient',
        index: 7,
        maxAttempts: 3,
        signupFn
      })
    ).rejects.toThrow('email rejected');
    expect(signupFn).toHaveBeenCalledTimes(1);
  });

  test('rejects invalid positive-integer settings', () => {
    expect(positiveInteger('3', 1, 'samples')).toBe(3);
    expect(() => positiveInteger('0', 1, 'samples')).toThrow('samples must be a positive integer');
    expect(() => positiveInteger('1.5', 1, 'samples')).toThrow('samples must be a positive integer');
  });

  test('boundedMap preserves input ordering while limiting active workers', async () => {
    let active = 0;
    let peak = 0;
    const results = await boundedMap([1, 2, 3, 4, 5], 2, async (value: number) => {
      active += 1;
      peak = Math.max(peak, active);
      await new Promise(resolve => setTimeout(resolve, 2));
      active -= 1;
      return value * 10;
    });

    expect(results).toEqual([10, 20, 30, 40, 50]);
    expect(peak).toBeLessThanOrEqual(2);
  });

  test('chunks provisioning work into bounded windows without losing ordering', () => {
    expect(chunk([1, 2, 3, 4, 5], 2)).toEqual([[1, 2], [3, 4], [5]]);
    expect(RUNNER_SOURCE).toContain("broker.call(\n    'auth.awaitBootstrapComplete'");
    expect(RUNNER_SOURCE).toContain('process.env.APDM_P8_PROVISION_BATCH_SIZE');
    expect(RUNNER_SOURCE).toContain('process.env.APDM_P8_BOOTSTRAP_CONCURRENCY');
    expect(RUNNER_SOURCE).toContain('for (const indexBatch of chunk(indexes, batchSize))');
  });

  test('refuses mislabeled or partial-failure measurement records', () => {
    expect(() => assertUsableRecord({ phase: 'APDM-P8-A', recipientCount: 10, errors: [] }, 10)).not.toThrow();
    expect(() => assertUsableRecord({ phase: 'APDM-P8-A', recipientCount: 1, errors: [] }, 10)).toThrow(
      'does not match'
    );
    expect(() =>
      assertUsableRecord(
        {
          phase: 'APDM-P8-A',
          recipientCount: 10,
          errors: [
            {
              source: 'detached-local-delivery-count-mismatch',
              expectedRecipientCount: 10,
              successfulRecipientCount: 9
            }
          ]
        },
        10
      )
    ).toThrow('contains delivery/instrumentation errors');
  });
  test('append mode keeps a manifest that already has enough recipients without contacting the backend', async () => {
    const os = require('os');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'apdm-p8-append-'));
    const manifestPath = path.join(dir, 'actors.json');
    const manifest = {
      version: 1,
      runId: 'p81234567890',
      sender: { webId: 'https://pod.example/s' },
      recipients: [{}, {}, {}]
    };
    fs.writeFileSync(manifestPath, JSON.stringify(manifest));
    // No transporter is reachable here: returning early proves nothing was provisioned.
    await expect(provisionActors({ manifestPath, recipientCount: 3, append: true })).resolves.toEqual(manifest);
    expect(normalizeRunId(manifest.runId)).toBe(manifest.runId);
    fs.writeFileSync(manifestPath, JSON.stringify({ recipients: [] }));
    expect(() => readExistingManifest(manifestPath)).toThrow('not a provisioning manifest');
    expect(readExistingManifest(path.join(dir, 'missing.json'))).toBeNull();
    fs.rmSync(dir, { recursive: true, force: true });
  });
});
