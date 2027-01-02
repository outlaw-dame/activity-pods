'use strict';

const { inboundActivity, boundedMap } = require('../scripts/apdm-inbound-measure.ts');

describe('inbound delivery benchmark', () => {
  test('activities are deterministic per count and sample, so variants store the same data', () => {
    expect(inboundActivity(200, 1)).toEqual(inboundActivity(200, 1));
    expect(inboundActivity(200, 1).id).not.toBe(inboundActivity(200, 2).id);
    const activity = inboundActivity(100, 3);
    expect(activity.actor).toBe(activity.object.attributedTo);
    expect(activity.object.id.startsWith('https://remote.example/')).toBe(true);
  });

  test('bounded concurrency keeps result order and never exceeds the bound', async () => {
    let running = 0;
    let peak = 0;
    const results = await boundedMap([1, 2, 3, 4, 5], 2, async (n: number) => {
      running += 1;
      peak = Math.max(peak, running);
      await new Promise(resolve => setTimeout(resolve, 5));
      running -= 1;
      return n * 2;
    });
    expect(results).toEqual([2, 4, 6, 8, 10]);
    expect(peak).toBe(2);
  });
});
