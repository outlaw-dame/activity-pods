'use strict';

const TimerService = require('../../../app-framework/app/services/utils/timer');

function createTimerContext() {
  const createJob = jest.fn();
  const context = {
    createJob,
    logger: { warn: jest.fn() },
    actions: { delete: jest.fn(async () => undefined) },
    serializeKey: TimerService.methods.serializeKey
  };
  return context;
}

describe('app-framework timer service', () => {
  test('ignores an invalid time instead of running the job immediately (upstream 0a29c402)', async () => {
    const context = createTimerContext();
    await TimerService.actions.set.call(context, {
      params: { key: ['reminder', '1'], time: 'not-a-date', actionName: 'x.y', params: {} }
    });
    expect(context.createJob).not.toHaveBeenCalled();
    expect(context.logger.warn).toHaveBeenCalledWith(expect.stringContaining('reminder|1'));
  });

  test('schedules a valid time with a numeric delay and bounded retention', async () => {
    const context = createTimerContext();
    const time = new Date(Date.now() + 60_000).toISOString();
    await TimerService.actions.set.call(context, {
      params: { key: 'k', time, actionName: 'x.y', params: { a: 1 } }
    });
    expect(context.createJob).toHaveBeenCalledTimes(1);
    const [queue, name, data, options] = context.createJob.mock.calls[0];
    expect(queue).toBe('timeout');
    expect(name).toBe('k');
    expect(data).toEqual({ actionName: 'x.y', params: { a: 1 }, time });
    expect(Number.isFinite(options.delay)).toBe(true);
    expect(options.delay).toBeGreaterThan(0);
    expect(options.removeOnComplete).toBe(10000);
    expect(options.removeOnFail).toBe(10000);
  });
});
