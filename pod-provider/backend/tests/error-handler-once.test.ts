export {};
const errorHandler = require('../config/errorHandler.js');

describe('the broker error log', () => {
  let error: jest.SpyInstance;
  beforeEach(() => {
    error = jest.spyOn(console, 'error').mockImplementation(() => undefined);
  });
  afterEach(() => error.mockRestore());

  const pass = (err: unknown, service: string) => {
    expect(() => errorHandler(err, { ctx: {}, service: { fullName: service } })).toThrow();
  };

  test('logs an error once, by the service that threw it, and still throws it at every call', () => {
    const err = new Error('Container not found');
    pass(err, 'ldp.container');
    pass(err, 'app-registrations');
    pass(err, 'activitypub.collection');
    expect(error).toHaveBeenCalledTimes(1);
    expect(error.mock.calls[0][1]).toContain('"service":"ldp.container"');
  });

  test('logs every separate error, also when the message is the same', () => {
    pass(new Error('same'), 'a');
    pass(new Error('same'), 'a');
    expect(error).toHaveBeenCalledTimes(2);
  });

  test('outside a request it logs without throwing', () => {
    expect(() => errorHandler(new Error('startup'), {})).not.toThrow();
    expect(error).toHaveBeenCalledTimes(1);
  });
});
