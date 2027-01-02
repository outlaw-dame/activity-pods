// The Pod's sign-in route goes in after every other service has added its own (utils/wait-for-other-services.mts),
// on a real Moleculer broker, so a change in how Moleculer records started services is noticed.

import type { ServiceSchema } from 'moleculer';

const path = require('node:path') as typeof import('node:path');
const { ServiceBroker } = require(path.join(__dirname, '../node_modules/moleculer')) as typeof import('moleculer');
const { waitForOtherServices } =
  require('../utils/wait-for-other-services.mts') as typeof import('../utils/wait-for-other-services.mts');

const pause = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));

/** Start a broker with a service that waits for the others, and answer what happened in order. */
async function start(others: (order: string[]) => ServiceSchema[], options?: { timeoutMs?: number }) {
  const order: string[] = [];
  let late: string[] | undefined;
  const broker = new ServiceBroker({ logger: false, dependencyInterval: 5 });
  broker.createService({
    name: 'last',
    async started() {
      late = await waitForOtherServices(this.broker, 'last', { intervalMs: 5, ...options });
      order.push('last');
    }
  });
  for (const schema of others(order)) broker.createService(schema);
  await broker.start();
  await broker.stop();
  return { order, late };
}

const slow = (name: string, ms: number, order: string[], extra: Partial<ServiceSchema> = {}): ServiceSchema => ({
  name,
  async started() {
    await pause(ms);
    order.push(name);
  },
  ...extra
});

test('goes on once every other service has started, those with dependencies and versions too', async () => {
  const { order, late } = await start(order => [
    slow('chained', 20, order, { dependencies: ['first'] }),
    slow('first', 40, order),
    slow('versioned', 30, order, { version: 2 })
  ]);
  expect(order[order.length - 1]).toBe('last');
  expect(order.slice(0, -1).sort()).toEqual(['chained', 'first', 'versioned']);
  expect(late).toEqual([]);
});

test('waits for a service that another one creates as it starts', async () => {
  const { order } = await start(order => [
    {
      name: 'parent',
      async started() {
        await pause(20);
        this.broker.createService(slow('child', 40, order));
        order.push('parent');
      }
    }
  ]);
  expect(order).toEqual(['parent', 'child', 'last']);
});

test('does not stop the start when a service waits for it: gives up and names that service', async () => {
  const { order, late } = await start(order => [slow('waits-for-last', 0, order, { dependencies: ['last'] })], {
    timeoutMs: 60
  });
  expect(order).toEqual(['last', 'waits-for-last']);
  expect(late).toEqual(['waits-for-last']);
});
