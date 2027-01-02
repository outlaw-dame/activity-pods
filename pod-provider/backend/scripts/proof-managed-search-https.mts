/** Disposable HTTPS proof; the normal provider never imports this module. */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { request } from 'node:https';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { resolvePublicSearchConsent } from '../utils/search-consent.mts';

const require = createRequire(import.meta.url);
const { ServiceBroker } = require('moleculer');
const Web = require('moleculer-web');
const route = '/api/internal/activitypub-bridge';
const path = route + '/disposable-current-search';
const scope = 'disposable:managed-current-search';
// Disposable native-store qualification budgets, not a production SLA.
const lifetime = 8000;
const nativeReadBudgetMs = 4000;
const syntheticTimeoutMs = 100;
const httpDeadlineMs = 6000;
const token = () => randomBytes(32).toString('hex');
const hex = /^[a-f0-9]{64}$/u;
type Json = Record<string, unknown>;
interface Source { actor: Json; object: Json | null }
type Decision = 'public' | 'not-public' | 'unavailable';

const record = (value: unknown): value is Json =>
  value !== null && typeof value === 'object' && !Array.isArray(value);
const keys = (value: Json, expected: string[]) => {
  const actual = Object.keys(value).sort();
  const sorted = [...expected].sort();
  return actual.length === sorted.length && actual.every((key, i) => key === sorted[i]);
};
const canonical = (value: Json) => JSON.stringify(Object.entries(value).sort(([a], [b]) => a.localeCompare(b)));
const signature = (key: Buffer, body: Json) => createHmac('sha256', key).update(canonical(body)).digest('hex');
const equal = (actual: unknown, expected: string) =>
  typeof actual === 'string' && hex.test(actual) &&
  timingSafeEqual(Buffer.from(actual, 'hex'), Buffer.from(expected, 'hex'));

export async function proveManagedSearchHttps(selector: Record<string, string>, observe: () => Promise<Source | null>,
  run: (check: (decision: Decision) => Promise<void>) => Promise<void>) {
  assert.equal(process.env.NODE_ENV, 'test');
  assert.equal(process.env.APODS_MANAGED_SOURCE_RECEIPT_DISPOSABLE, 'confirmed');
  const dir = await mkdtemp(join(tmpdir(), 'managed-current-search-'));
  const broker = new ServiceBroker({ logger: false, nodeID: 'managed-search-https-fixture' });
  const requestKey = randomBytes(32);
  const responseKey = randomBytes(32);
  const seen = new Set<string>();
  const used = new Set<string>();
  const expected = Object.freeze({ ...selector });
  let audience = '';
  let observeMode = 'native';
  let reads = 0;
  let inFlight = false;
  let nativeTimeouts = 0;
  let nativeErrors = 0;
  let maxNativeReadMs = 0;
  try {
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
      '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1',
      '-keyout', join(dir, 'key.pem'), '-out', join(dir, 'cert.pem')], { stdio: 'ignore' });
    const [cert, key] = await Promise.all([readFile(join(dir, 'cert.pem')), readFile(join(dir, 'key.pem'))]);
    const api = broker.createService({ mixins: [Web], settings: {
      ip: '127.0.0.1', port: 0, https: { cert, key }, routes: [], requestTimeout: httpDeadlineMs
    } });
    broker.createService({ name: 'managed-current-search-fixture', actions: {
      observe: { async handler(ctx: { params: { body: unknown; query: Json }; meta: Json }) {
        const { body, query } = ctx.params;
        const reject = (status: number) => { ctx.meta.$statusCode = status; return { error: 'refused' }; };
        if (!record(body) || Object.keys(query).length || !keys(body, ['audience','scope','nonce','expires','source']) ||
            !record(body.source) || !keys(body.source, Object.keys(expected)) ||
            typeof body.nonce !== 'string' || !hex.test(body.nonce) || typeof body.expires !== 'number' ||
            !Number.isSafeInteger(body.expires)) return reject(400);
        if (ctx.meta.exactEndpoint !== true) return reject(400);
        const requestedSource = body.source;
        if (!equal(ctx.meta.requestTag, signature(requestKey, body))) return reject(401);
        const now = Date.now();
        if (body.audience !== audience || body.scope !== scope ||
            !Object.entries(expected).every(([name, value]) => requestedSource[name] === value) ||
            body.expires <= now || body.expires > now + lifetime || seen.has(body.nonce)) return reject(403);
        if (seen.size >= 96 || inFlight) return reject(503);
        seen.add(body.nonce);
        reads += 1;
        inFlight = true;
        let decision: Decision = 'unavailable';
        const mode = observeMode;
        const started = performance.now();
        const deadline = AbortSignal.timeout(mode === 'timeout' ? syntheticTimeoutMs : nativeReadBudgetMs);
        const read = Promise.resolve().then<Source | null>(() => {
          if (mode === 'partial') return { actor: { id: expected.actorUri }, object: null };
          if (mode === 'timeout') return new Promise<null>(resolve => deadline.addEventListener('abort', () => resolve(null), { once: true }));
          return observe();
        }).finally(() => { inFlight = false; });
        try {
          const source = await Promise.race([read, new Promise<null>(resolve =>
            deadline.addEventListener('abort', () => resolve(null), { once: true }))]);
          if (mode === 'timeout') await read; // Only the controlled simulation is guaranteed to settle on abort.
          if (mode === 'native') {
            maxNativeReadMs = Math.max(maxNativeReadMs, performance.now() - started);
            if (deadline.aborted) nativeTimeouts += 1;
          }
          if (!deadline.aborted && source && source.object &&
              source.actor.id === expected.actorUri && source.object.id === expected.rootUri) {
            const policy = resolvePublicSearchConsent(source.object, { attributedToActor: source.actor, localActor: true });
            if (policy.isPublic) decision = 'public';
            else if (policy.explicitlySet) decision = 'not-public';
          }
        } catch {
          if (mode === 'native') nativeErrors += 1;
          // Unavailable is distinct from an explicit search restriction.
        }
        const payload = { audience, scope, nonce: body.nonce, sourceDigest: expected.activityDigest,
          requestTag: ctx.meta.requestTag, expires: Math.min(body.expires, Date.now() + 1000), decision };
        return { ...payload, tag: signature(responseKey, payload) };
      } }
    } });
    await broker.start();
    audience = 'https://127.0.0.1:' + api.server.address().port + path;
    await broker.call('api.addRoute', { route: {
      path: route, mappingPolicy: 'restrict', mergeParams: false,
      bodyParsers: { json: { strict: true, limit: '8kb' } },
      aliases: { 'POST /disposable-current-search': 'managed-current-search-fixture.observe' },
      onBeforeCall(ctx: { meta: Json }, _route: unknown, req: { headers: Json; originalUrl?: string }) {
        ctx.meta.requestTag = req.headers['x-fixture-request-auth'];
        ctx.meta.exactEndpoint = req.originalUrl === path && req.headers.host === new URL(audience).host;
        ctx.meta.$responseHeaders = { 'Cache-Control': 'no-store' };
      }
    } });
    const challenge = () => ({ audience, scope, nonce: token(), expires: Date.now() + lifetime, source: expected });
    const post = (body: Json, tag = signature(requestKey, body)) =>
      new Promise<{ status: number; data: Json }>((resolve, reject) => {
        const payload = JSON.stringify(body);
        const req = request(audience, { method: 'POST', ca: cert, agent: false, signal: AbortSignal.timeout(httpDeadlineMs),
          headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload), 'X-Fixture-Request-Auth': tag } }, res => {
          let received = '';
          let receivedBytes = 0;
          res.setEncoding('utf8');
          res.on('data', chunk => {
            receivedBytes += Buffer.byteLength(chunk);
            if (receivedBytes > 4096) { req.destroy(Error('Response limit')); return; }
            received += chunk;
          });
          res.on('error', reject);
          res.on('end', () => {
            try { resolve({ status: res.statusCode!, data: JSON.parse(received) }); } catch (error) { reject(error); }
          });
        });
        req.setTimeout(httpDeadlineMs, () => req.destroy(Error('HTTPS deadline')));
        req.on('error', reject);
        req.end(payload);
      });
    const verify = (body: ReturnType<typeof challenge>, data: Json, now = Date.now()) => {
      const { tag, ...payload } = data;
      assert.ok(keys(payload, ['audience','scope','nonce','sourceDigest','requestTag','expires','decision']));
      assert.ok(equal(tag, signature(responseKey, payload)));
      assert.deepEqual([payload.audience, payload.scope, payload.nonce, payload.sourceDigest, payload.requestTag],
        [audience, scope, body.nonce, expected.activityDigest, signature(requestKey, body)]);
      assert.ok(typeof payload.expires === 'number' && payload.expires > now && payload.expires <= body.expires);
      assert.ok(payload.decision === 'public' || payload.decision === 'not-public' || payload.decision === 'unavailable');
      assert.ok(!used.has(body.nonce), 'response replay');
      used.add(body.nonce);
      return payload.decision;
    };
    const check = async (decision: Decision) => {
      const body = challenge();
      const response = await post(body);
      assert.equal(response.status, 200);
      assert.equal(verify(body, response.data), decision);
      assert.equal(nativeTimeouts, 0, 'native source observation exceeded fixture deadline');
      assert.equal(nativeErrors, 0, 'native source observation threw');
    };
    const original = challenge();
    const before = reads;
    assert.equal((await post(original, token())).status, 401);
    for (const invalid of [
      { ...original, audience: audience + '/' }, { ...original, scope: 'other' },
      { ...original, expires: Date.now() - 1 },
      { ...original, source: { ...expected, rootUri: expected.actorUri } },
      { ...original, source: { ...expected, activityDigest: token() } }
    ]) assert.equal((await post(invalid)).status, 403);
    assert.equal(reads, before);
    const baseline = await post(original);
    assert.equal(baseline.status, 200);
    assert.throws(() => verify(challenge(), baseline.data));
    assert.throws(() => verify(original, baseline.data, original.expires + 1));
    assert.throws(() => verify(original, { ...baseline.data, decision: 'public' }));
    assert.equal(verify(original, baseline.data), 'unavailable');
    assert.equal(nativeTimeouts, 0, 'baseline native source observation exceeded fixture deadline');
    assert.equal(nativeErrors, 0, 'baseline native source observation threw');
    assert.throws(() => verify(original, baseline.data));
    assert.equal((await post(original)).status, 403);
    observeMode = 'partial'; await check('unavailable');
    observeMode = 'timeout'; await check('unavailable');
    observeMode = 'native';
    await run(check);
    assert.equal(nativeTimeouts, 0);
    assert.equal(nativeErrors, 0);
    console.log('ok fixture HTTPS authenticated current search: verified request scope, source, timeout, replay and fresh native policy', { maxNativeReadMs: Math.round(maxNativeReadMs), nativeReadBudgetMs });
  } finally {
    await broker.stop();
    await rm(dir, { recursive: true, force: true });
  }
}
