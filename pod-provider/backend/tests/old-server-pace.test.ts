'use strict';

// How fast an old server is asked for pictures while accounts move in from it.

const { OldServerPace }: typeof import('../lib/old-server-pace.mts') = require('../lib/old-server-pace.mts');

const MINUTE = 60_000;
const OLD = 'https://old.example';

function setUp(inAWindow: number) {
  const clock = { now: 1_800_000_000_000 };
  const pace = new OldServerPace({
    now: () => clock.now,
    wait: async ms => {
      clock.now += ms;
    },
    inAWindow
  });
  const start = clock.now;
  return { pace, clock, passed: () => clock.now - start };
}
const headers = (all: Record<string, string>) => ({ get: (name: string) => all[name] ?? null });

test('asks as fast as it can up to the limit, then waits for the next five minutes', async () => {
  const { pace, passed } = setUp(3);
  for (let n = 0; n < 3; n += 1) await pace.turn(OLD);
  expect(passed()).toBe(0);
  await pace.turn('https://other.example');
  expect(passed()).toBe(0);
  await pace.turn(OLD);
  expect(passed()).toBe(5 * MINUTE);
});

test('after a refusal everyone waits until the time the server names', async () => {
  const { pace, clock, passed } = setUp(100);
  await pace.turn(OLD);
  pace.hold(OLD, headers({ 'ratelimit-reset': String(clock.now / 1000 + 90) }));
  await pace.turn(OLD);
  expect(passed()).toBe(90_000);
  pace.hold(OLD, headers({ 'retry-after': '20' }));
  // An earlier time does not shorten the wait, and no server can make us wait for hours.
  pace.hold(OLD, headers({ 'retry-after': '1' }));
  await pace.turn(OLD);
  expect(passed()).toBe(110_000);
  pace.hold(OLD, headers({ 'retry-after': '86400' }));
  await pace.turn(OLD);
  expect(passed()).toBe(110_000 + 10 * MINUTE);
  pace.hold(OLD, headers({ 'retry-after': 'Fri, 01 Jan 2027 00:00:00 GMT' }));
  await pace.turn(OLD);
  expect(passed()).toBe(110_000 + 10 * MINUTE + 30_000);
});

test('a wait can be broken off', async () => {
  const { pace } = setUp(1);
  await pace.turn(OLD);
  let looks = 0;
  const waiting = pace.turn(OLD, () => {
    looks += 1;
    if (looks > 3) throw new Error('stopping');
  });
  await expect(waiting).rejects.toThrow('stopping');
});
