// node --test scripts/deploy/railway.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  RailwayClient,
  RailwayError,
  validatePlan,
  deployPlan,
  checkSchema,
  startDeployment
} from './railway.mjs';

const ENV = '11111111-1111-4111-8111-111111111111';
const OTHER_ENV = '22222222-2222-4222-8222-222222222222';
const SVC_A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const SVC_B = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
const img = n => `ghcr.io/outlaw-dame/app@sha256:${String(n).repeat(64).slice(0, 64)}`;

const SCHEMA = {
  q: {
    fields: [
      { name: 'projectToken', args: [] },
      { name: 'serviceInstance', args: [{ name: 'serviceId' }, { name: 'environmentId' }] },
      { name: 'deployment', args: [{ name: 'id' }] },
      { name: 'deploymentLogs', args: [{ name: 'deploymentId' }] },
      { name: 'deployments', args: [{ name: 'input' }] }
    ]
  },
  m: {
    fields: [
      { name: 'serviceInstanceUpdate', args: [{ name: 'serviceId' }, { name: 'environmentId' }, { name: 'input' }] },
      { name: 'serviceInstanceDeployV2', args: [{ name: 'serviceId' }, { name: 'environmentId' }] }
    ]
  },
  u: { inputFields: [{ name: 'source' }] },
  s: { inputFields: [{ name: 'image' }] }
};

/** A small in-memory Railway: images per service, deployments with scripted outcomes. */
function fakeRailway({ tokenEnv = ENV, outcomes = {}, later = {}, schema = SCHEMA, failFirstDeployCall = false, startImages } = {}) {
  const images = new Map(
    startImages ?? [
      [SVC_A, img(1)],
      [SVC_B, img(2)]
    ]
  );
  const deployments = new Map();
  const calls = [];
  let n = 0;
  let deployCalls = 0;
  const fetchImpl = async (_url, init) => {
    assert.equal(init.headers['project-access-token'], 'secret-token');
    const { query, variables } = JSON.parse(init.body);
    calls.push(query.replace(/\s+/g, ' ').trim().slice(0, 40));
    const ok = data => ({ ok: true, status: 200, json: async () => ({ data }) });
    if (query.includes('__type')) return ok(schema);
    if (query.includes('projectToken')) return ok({ projectToken: { projectId: 'p', environmentId: tokenEnv } });
    if (query.includes('serviceInstanceUpdate')) {
      images.set(variables.serviceId, variables.input.source.image);
      return ok({ serviceInstanceUpdate: true });
    }
    if (query.includes('serviceInstance(')) return ok({ serviceInstance: { source: { image: images.get(variables.serviceId) } } });
    if (query.includes('serviceInstanceDeployV2')) {
      deployCalls++;
      const id = `dep-${++n}`;
      const image = images.get(variables.serviceId);
      deployments.set(id, { serviceId: variables.serviceId, image, polls: 0, createdAt: new Date().toISOString() });
      if (failFirstDeployCall && deployCalls === 1) throw new TypeError('socket hang up');
      return ok({ serviceInstanceDeployV2: id });
    }
    if (query.includes('deployments(')) {
      const entries = [...deployments.entries()].filter(([, d]) => d.serviceId === variables.input.serviceId);
      const [id, d] = entries.at(-1) ?? [];
      return ok({ deployments: { edges: id ? [{ node: { id, status: 'BUILDING', createdAt: d.createdAt } }] : [] } });
    }
    if (query.includes('deployment(')) {
      const d = deployments.get(variables.id);
      d.polls++;
      const final = outcomes[d.image] ?? 'SUCCESS';
      // `later` is what a deployment turns into after it first reported its outcome
      // (a service with no health check that crashes after start).
      const status = d.polls < 2 ? 'DEPLOYING' : d.polls > 2 && later[d.image] ? later[d.image] : final;
      return ok({ deployment: { id: variables.id, status } });
    }
    throw new Error(`unexpected query ${query}`);
  };
  return { fetchImpl, images, deployments, calls, deployCalls: () => deployCalls };
}

const client = fake => new RailwayClient({ token: 'secret-token', fetchImpl: fake.fetchImpl, baseDelayMs: 1 });
const quiet = { pollMs: 1, timeoutMs: 2000, settleMs: 0, log: () => {} };
const plan = services => ({ environmentId: ENV, services });

test('validatePlan accepts digest-pinned images only', () => {
  assert.doesNotThrow(() => validatePlan(plan([{ label: 'a', serviceId: SVC_A, image: img(3) }])));
  assert.throws(() => validatePlan(plan([{ label: 'a', serviceId: SVC_A, image: 'ghcr.io/outlaw-dame/app:latest' }])), /digest/);
  assert.throws(() => validatePlan(plan([{ label: 'a', serviceId: SVC_A, image: `docker.io/evil/app@sha256:${'a'.repeat(64)}` }])), /start with/);
  assert.throws(
    () =>
      validatePlan(
        plan([
          { label: 'a', serviceId: SVC_A, image: img(3) },
          { label: 'b', serviceId: SVC_A, image: img(4) }
        ])
      ),
    /twice/
  );
  assert.throws(() => validatePlan({ environmentId: 'staging', services: [] }), /environmentId/);
});

test('deploys services in order and records the earlier image', async () => {
  const fake = fakeRailway();
  const results = await deployPlan(
    client(fake),
    plan([
      { label: 'pipeline', serviceId: SVC_B, image: img(4) },
      { label: 'sidecar', serviceId: SVC_A, image: img(3) }
    ]),
    quiet
  );
  assert.deepEqual(
    results.map(r => [r.label, r.status, r.previousImage]),
    [
      ['pipeline', 'SUCCESS', img(2)],
      ['sidecar', 'SUCCESS', img(1)]
    ]
  );
  assert.equal(fake.images.get(SVC_A), img(3));
  assert.equal(fake.images.get(SVC_B), img(4));
});

test('refuses a token from another environment before changing anything', async () => {
  const fake = fakeRailway({ tokenEnv: OTHER_ENV });
  await assert.rejects(deployPlan(client(fake), plan([{ label: 'a', serviceId: SVC_A, image: img(3) }]), quiet), /different Railway environment/);
  assert.equal(fake.images.get(SVC_A), img(1));
  assert.ok(!fake.calls.some(c => c.includes('serviceInstanceUpdate')));
});

test('stops when the API schema moved, before changing anything', async () => {
  const fake = fakeRailway({ schema: { ...SCHEMA, s: { inputFields: [{ name: 'repo' }] } } });
  await assert.rejects(checkSchema(client(fake)), /ServiceSourceInput.image/);
  await assert.rejects(deployPlan(client(fake), plan([{ label: 'a', serviceId: SVC_A, image: img(3) }]), quiet), /Nothing was changed/);
  assert.equal(fake.images.get(SVC_A), img(1));
});

test('stops at the first failed service and leaves later ones alone', async () => {
  const fake = fakeRailway({ outcomes: { [img(4)]: 'CRASHED' } });
  await assert.rejects(
    deployPlan(
      client(fake),
      plan([
        { label: 'pipeline', serviceId: SVC_B, image: img(4) },
        { label: 'sidecar', serviceId: SVC_A, image: img(3) }
      ]),
      quiet
    ),
    error => {
      assert.match(error.message, /pipeline did not deploy: .*CRASHED/);
      assert.deepEqual(
        error.results.map(r => r.label),
        ['pipeline']
      );
      return true;
    }
  );
  assert.equal(fake.images.get(SVC_A), img(1), 'the sidecar must not move after the pipeline failed');
});

test('rolls changed services back to their earlier images when asked', async () => {
  const fake = fakeRailway({ outcomes: { [img(3)]: 'FAILED' } });
  await assert.rejects(
    deployPlan(
      client(fake),
      plan([
        { label: 'pipeline', serviceId: SVC_B, image: img(4) },
        { label: 'sidecar', serviceId: SVC_A, image: img(3) }
      ]),
      { ...quiet, rollbackOnFailure: true }
    ),
    error => {
      assert.deepEqual(
        error.results.map(r => [r.label, Boolean(r.rolledBack)]),
        [
          ['pipeline', true],
          ['sidecar', true]
        ]
      );
      return true;
    }
  );
  assert.equal(fake.images.get(SVC_A), img(1));
  assert.equal(fake.images.get(SVC_B), img(2));
});

test('a lost deploy answer never adopts or starts a second deployment', async () => {
  const fake = fakeRailway({ failFirstDeployCall: true });
  await assert.rejects(startDeployment(client(fake), SVC_A, ENV), error => error.ambiguous && /observed deployment: dep-1/.test(error.message));
  assert.equal(fake.deployCalls(), 1);
});

test('ambiguous start with rollback enabled stops all subsequent mutations', async () => {
  const fake = fakeRailway({ failFirstDeployCall: true });
  await assert.rejects(deployPlan(client(fake), plan([{label:'a',serviceId:SVC_A,image:img(3)},{label:'b',serviceId:SVC_B,image:img(4)}]), {...quiet,rollbackOnFailure:true}), error => {
    assert.equal(error.ambiguous,true);
    assert.equal(error.results[0].requiresReconciliation,true);
    assert.equal(error.results.length,1);
    return true;
  });
  assert.equal(fake.deployCalls(),1);
  assert.equal(fake.images.get(SVC_A),img(3));
  assert.equal(fake.images.get(SVC_B),img(2));
});

test('retries rate limits, never leaks the token in errors', async () => {
  let n = 0;
  const fetchImpl = async () => {
    n++;
    if (n < 3) return { ok: false, status: 429, json: async () => ({}) };
    return { ok: true, status: 200, json: async () => ({ errors: [{ message: 'Not Authorized' }] }) };
  };
  const c = new RailwayClient({ token: 'secret-token', fetchImpl, baseDelayMs: 1 });
  await assert.rejects(c.request('query { x }'), error => {
    assert.ok(error instanceof RailwayError);
    assert.match(error.message, /Not Authorized/);
    assert.ok(!error.message.includes('secret-token'));
    return true;
  });
  assert.equal(n, 3);
});

test('a timeout waiting for a deployment fails the run', async () => {
  const fake = fakeRailway({ outcomes: { [img(3)]: 'DEPLOYING' } });
  await assert.rejects(
    deployPlan(client(fake), plan([{ label: 'a', serviceId: SVC_A, image: img(3) }]), { ...quiet, timeoutMs: 30 }),
    /still DEPLOYING/
  );
});

test('ensure-secrets creates only missing shared variables and never returns values', async () => {
  const { ensureSecrets, parseSecretSpecs } = await import('./railway.mjs');
  const stored = { KEEP_ME: 'existing-value', EMPTY_ONE: '', DEPLOY_SECRETS_CREATED: 'SEALED_ONE' };
  const upserts = [];
  const fetchImpl = async (_url, init) => {
    const { query, variables } = JSON.parse(init.body);
    const ok = data => ({ ok: true, status: 200, json: async () => ({ data }) });
    if (query.includes('__type'))
      return ok({
        q: { fields: [{ name: 'variables', args: [{ name: 'projectId' }, { name: 'environmentId' }] }] },
        m: { fields: [{ name: 'variableUpsert', args: [{ name: 'input' }] }] },
        i: { inputFields: ['projectId', 'environmentId', 'name', 'value', 'skipDeploys'].map(name => ({ name })) }
      });
    if (query.includes('projectToken')) return ok({ projectToken: { projectId: 'p', environmentId: ENV } });
    if (query.includes('variableUpsert')) {
      upserts.push(variables.input);
      stored[variables.input.name] = variables.input.value;
      return ok({ variableUpsert: true });
    }
    if (query.includes('variables(')) return ok({ variables: { ...stored } });
    throw new Error(`unexpected ${query}`);
  };
  const c = new RailwayClient({ token: 'secret-token', fetchImpl, baseDelayMs: 1 });
  // SEALED_ONE: created by an earlier run and sealed since, so the API no longer lists it.
  const results = await ensureSecrets(c, ENV, parseSecretSpecs('KEEP_ME:hex,EMPTY_ONE:hex,SEALED_ONE:hex,NEW_ONE'));
  assert.deepEqual(results, [
    { name: 'KEEP_ME', action: 'kept' },
    { name: 'EMPTY_ONE', action: 'kept' },
    { name: 'SEALED_ONE', action: 'kept' },
    { name: 'NEW_ONE', action: 'created' }
  ]);
  assert.equal(stored.KEEP_ME, 'existing-value');
  assert.equal(stored.EMPTY_ONE, '');
  assert.equal(stored.SEALED_ONE, undefined);
  assert.match(stored.NEW_ONE, /^[0-9a-f]{64}$/);
  assert.equal(stored.DEPLOY_SECRETS_CREATED, 'NEW_ONE,SEALED_ONE');
  // The name is recorded only after the value was written.
  assert.deepEqual(upserts.map(u => u.name), ['NEW_ONE', 'DEPLOY_SECRETS_CREATED']);
  assert.ok(upserts.every(u => u.skipDeploys === true && u.projectId === 'p' && u.environmentId === ENV));
  assert.ok(!JSON.stringify(results).includes(stored.NEW_ONE));
});

test('ensure-secrets refuses bad names, formats and repeats', async () => {
  const { parseSecretSpecs } = await import('./railway.mjs');
  assert.throws(() => parseSecretSpecs('lower:hex'), /bad secret name/);
  assert.throws(() => parseSecretSpecs('GOOD_NAME:base32'), /bad secret format/);
  assert.throws(() => parseSecretSpecs('A_ONE,A_ONE'), /twice/);
  assert.throws(() => parseSecretSpecs(''), /no secrets/);
});

function secretsFake(variablesAnswer, { skipDeploys = true, failSecretWrite = false } = {}) {
  const upserts = [];
  const stored = variablesAnswer && typeof variablesAnswer === 'object' && !Array.isArray(variablesAnswer) ? variablesAnswer : null;
  const fetchImpl = async (_url, init) => {
    const { query, variables } = JSON.parse(init.body);
    const ok = data => ({ ok: true, status: 200, json: async () => ({ data }) });
    if (query.includes('__type'))
      return ok({
        q: { fields: [{ name: 'variables', args: [{ name: 'projectId' }, { name: 'environmentId' }] }] },
        m: { fields: [{ name: 'variableUpsert', args: [{ name: 'input' }] }] },
        i: {
          inputFields: ['projectId', 'environmentId', 'name', 'value', ...(skipDeploys ? ['skipDeploys'] : [])].map(name => ({ name }))
        }
      });
    if (query.includes('projectToken')) return ok({ projectToken: { projectId: 'p', environmentId: ENV } });
    if (query.includes('variableUpsert')) {
      if (failSecretWrite && !variables.input.name.startsWith('DEPLOY_SECRETS_CREATED')) {
        return { ok: true, status: 200, json: async () => ({ errors: [{ message: 'permission denied' }] }) };
      }
      upserts.push(variables.input.name);
      if (stored) stored[variables.input.name] = variables.input.value;
      return ok({ variableUpsert: true });
    }
    if (query.includes('variables(')) return ok({ variables: stored ? { ...stored } : variablesAnswer });
    throw new Error(`unexpected ${query}`);
  };
  return { client: new RailwayClient({ token: 'secret-token', fetchImpl, baseDelayMs: 1 }), upserts };
}

test('ensure-secrets creates nothing when the variables cannot be read as a map', async () => {
  const { ensureSecrets, parseSecretSpecs } = await import('./railway.mjs');
  for (const answer of [null, 'oops', ['A'], undefined]) {
    const { client: c, upserts } = secretsFake(answer);
    await assert.rejects(ensureSecrets(c, ENV, parseSecretSpecs('NEW_ONE')), /Nothing was changed/);
    assert.deepEqual(upserts, []);
  }
});

test('ensure-secrets refuses to run when variables cannot be set without redeploying', async () => {
  const { ensureSecrets, parseSecretSpecs } = await import('./railway.mjs');
  const { client: c, upserts } = secretsFake({}, { skipDeploys: false });
  await assert.rejects(ensureSecrets(c, ENV, parseSecretSpecs('NEW_ONE')), /skipDeploys/);
  assert.deepEqual(upserts, []);
});

test('a service that crashes after reporting SUCCESS fails the run and is rolled back', async () => {
  const fake = fakeRailway({ later: { [img(4)]: 'CRASHED' } });
  await assert.rejects(
    deployPlan(
      client(fake),
      plan([
        { label: 'a', serviceId: SVC_A, image: img(3) },
        { label: 'b', serviceId: SVC_B, image: img(4) }
      ]),
      { ...quiet, settleMs: 1, rollbackOnFailure: true }
    ),
    /b is CRASHED/
  );
  assert.equal(fake.images.get(SVC_A), img(1));
  assert.equal(fake.images.get(SVC_B), img(2));
});

test('rollback never puts back an image that is not digest-pinned under the prefix', async () => {
  const fake = fakeRailway({ outcomes: { [img(3)]: 'FAILED' }, startImages: [[SVC_A, 'ghcr.io/outlaw-dame/app:latest']] });
  let error;
  try {
    await deployPlan(client(fake), plan([{ label: 'a', serviceId: SVC_A, image: img(3) }]), { ...quiet, rollbackOnFailure: true });
  } catch (e) {
    error = e;
  }
  assert.match(error.message, /did not deploy/);
  assert.equal(fake.images.get(SVC_A), img(3));
  assert.match(error.results[0].rollbackError, /not digest-pinned/);
});

test('a GraphQL timeout on starting a deploy requires reconciliation, not a second deploy', async () => {
  let deployCalls = 0;
  const fetchImpl = async (_url, init) => {
    const { query } = JSON.parse(init.body);
    const ok = data => ({ ok: true, status: 200, json: async () => ({ data }) });
    if (query.includes('serviceInstanceDeployV2')) {
      deployCalls++;
      return { ok: true, status: 200, json: async () => ({ errors: [{ message: 'upstream request timeout' }] }) };
    }
    if (query.includes('deployments('))
      return ok({ deployments: { edges: deployCalls ? [{ node: { id: 'dep-new', status: 'BUILDING' } }] : [{ node: { id: 'dep-old', status: 'SUCCESS' } }] } });
    throw new Error(`unexpected ${query}`);
  };
  await assert.rejects(startDeployment(new RailwayClient({ token: 'secret-token', fetchImpl, baseDelayMs: 1 }), SVC_A, ENV), error => error.ambiguous && /observed deployment: dep-new/.test(error.message));
  assert.equal(deployCalls, 1);
});

test('ensure-secrets keeps its record under the name it is given', async () => {
  const { ensureSecrets, parseSecretSpecs } = await import('./railway.mjs');
  const { client: c, upserts } = secretsFake({ DEPLOY_SECRETS_CREATED_POD: 'OLD_ONE' });
  const results = await ensureSecrets(c, ENV, parseSecretSpecs('OLD_ONE,NEW_ONE'), { record: 'DEPLOY_SECRETS_CREATED_POD' });
  assert.deepEqual(results.map(r => r.action), ['kept', 'created']);
  assert.deepEqual(upserts, ['NEW_ONE', 'DEPLOY_SECRETS_CREATED_POD']);
  await assert.rejects(ensureSecrets(c, ENV, parseSecretSpecs('NEW_ONE'), { record: 'NEW_ONE' }), /--record/);
});

test('ensure-secrets records nothing when the secret write fails, so the next run creates it', async () => {
  const { ensureSecrets, parseSecretSpecs } = await import('./railway.mjs');
  const vars = {};
  const first = secretsFake(vars, { failSecretWrite: true });
  await assert.rejects(ensureSecrets(first.client, ENV, parseSecretSpecs('NEW_ONE')), /permission denied/);
  assert.deepEqual(first.upserts, []);
  assert.equal(vars.DEPLOY_SECRETS_CREATED, undefined);
  const second = secretsFake(vars);
  const results = await ensureSecrets(second.client, ENV, parseSecretSpecs('NEW_ONE'));
  assert.deepEqual(results, [{ name: 'NEW_ONE', action: 'created' }]);
  assert.match(vars.NEW_ONE, /^[0-9a-f]{64}$/);
});

test('a settle check that cannot read a status rolls back and keeps the results', async () => {
  const fake = fakeRailway();
  let settling = false;
  const fetchImpl = async (url, init) => {
    const { query } = JSON.parse(init.body);
    if (settling && query.includes('deployment(')) return { ok: false, status: 503, json: async () => ({}) };
    return fake.fetchImpl(url, init);
  };
  const c = new RailwayClient({ token: 'secret-token', fetchImpl, baseDelayMs: 1, retries: 1 });
  let error;
  try {
    await deployPlan(c, plan([{ label: 'a', serviceId: SVC_A, image: img(3) }]), {
      ...quiet,
      settleMs: 1,
      rollbackOnFailure: true,
      log: line => {
        if (line.startsWith('waiting')) settling = true;
        if (line.includes('rolling back')) settling = false;
      }
    });
  } catch (e) {
    error = e;
  }
  assert.match(error.message, /a is UNKNOWN \(Railway API HTTP 503\)/);
  assert.equal(error.results[0].previousImage, img(1));
  assert.equal(fake.images.get(SVC_A), img(1));
});

test('ambiguous response without visible deployment never replays the start', async () => {
  for (const failure of ['network','invalid-json','missing-id','try-again','http-503']) {
    let starts = 0;
    const fetchImpl = async (_url, init) => {
      const {query} = JSON.parse(init.body);
      if (query.includes('deployments(')) return {ok:true,status:200,json:async()=>({data:{deployments:{edges:[]}}})};
      if (!query.includes('serviceInstanceDeployV2')) throw Error('unexpected mutation');
      starts++;
      if (failure === 'network') throw new TypeError('lost');
      if (failure === 'invalid-json') return {ok:true,status:200,json:async()=>{throw Error('invalid')}};
      if (failure === 'try-again') return {ok:true,status:200,json:async()=>({errors:[{message:'try again'}]})};
      if (failure === 'http-503') return {ok:false,status:503,json:async()=>({})};
      return {ok:true,status:200,json:async()=>({data:{serviceInstanceDeployV2:null}})};
    };
    await assert.rejects(startDeployment(new RailwayClient({token:'secret-token',fetchImpl,baseDelayMs:1}),SVC_A,ENV),error=>error.ambiguous && /no retry or automatic rollback/.test(error.message));
    assert.equal(starts,1,failure);
  }
});
