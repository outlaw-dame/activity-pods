'use strict';

import type { ServiceBroker as Broker } from 'moleculer';

const { ServiceBroker } = require('moleculer');
const { UserSettingsApiService: serviceDefinition } = require('../services/dashboard/user-settings-api.service.mts');

const ALICE = 'http://localhost:3000/alice';
const BOB = 'http://localhost:3000/bob';

// These actions call another action of the service through this.actions, which makes a new context. Only a real broker
// shows whether the signed-in user and the parameters reach it.
describe('user-settings actions that call a local action', () => {
  const { whoami, dashboardRole, listProviderInboxEvents, listProviderInboxEventsInternal } = serviceDefinition.actions;
  let broker: Broker;

  beforeAll(async () => {
    broker = new ServiceBroker({ logger: false });
    broker.createService({
      name: 'user-settings-api',
      actions: { whoami, dashboardRole, listProviderInboxEvents, listProviderInboxEventsInternal },
      methods: serviceDefinition.methods,
      created() {
        Object.assign(this, {
          providerActors: new Set([ALICE]),
          _providerInboxEvents: [{ id: '1' }, { id: '2' }, { id: '3' }]
        });
      }
    });
    await broker.start();
  });

  afterAll(() => broker.stop());

  it('tells the provider and an ordinary user their dashboard role', async () => {
    const role = (webId: string) => broker.call('user-settings-api.dashboardRole', {}, { meta: { webId } });
    await expect(role(ALICE)).resolves.toMatchObject({ webId: ALICE, isProvider: true });
    await expect(role(BOB)).resolves.toMatchObject({ webId: BOB, isProvider: false });
  });

  it('still refuses the dashboard role to a visitor who is not signed in', async () => {
    await expect(broker.call('user-settings-api.dashboardRole')).rejects.toMatchObject({ code: 401 });
  });

  it('applies the limit to the provider inbox events, from the parameters or the query', async () => {
    const list = (params: Record<string, unknown>, meta?: Record<string, unknown>) =>
      broker.call('user-settings-api.listProviderInboxEvents', params, { meta: { webId: ALICE, ...meta } });
    await expect(list({ limit: 2 })).resolves.toEqual({ events: [{ id: '1' }, { id: '2' }], total: 3 });
    await expect(list({}, { $query: { limit: 1 } })).resolves.toEqual({ events: [{ id: '1' }], total: 3 });
  });

  it('refuses the provider inbox events to an ordinary user', async () => {
    await expect(
      broker.call('user-settings-api.listProviderInboxEvents', {}, { meta: { webId: BOB } })
    ).rejects.toMatchObject({ code: 403 });
  });
});
