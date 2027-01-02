jest.mock('moleculer-mail', () => ({}));
jest.mock('moleculer-bull', () => jest.fn(() => ({})));
jest.mock('@semapps/activitypub', () => ({ ActivitiesHandlerMixin: {} }));
jest.mock('@semapps/ldp', () => ({ arrayOf: (value: unknown) => value, isObject: () => false }));
jest.mock('../config/config', () => ({
  QUEUE_SERVICE_URL: 'redis://localhost:6379',
  FRONTEND_URL: 'https://pod.example',
  FROM_NAME: 'ActivityPods',
  FROM_EMAIL: 'notifications@pod.example',
  COLOR_PRIMARY: '#000000'
}));
jest.mock('../config/transport', () => ({}));

const { InternalOperatorAlertApiService: api } = require('../services/internal-operator-alert-api.service.mts');
const { MailNotificationsService: mail } = require('../services/mail-notifications.mts');

const TOKEN = 'd'.repeat(64);
const PARAMS = { title: 'A service stopped', lines: ['search-v1 is behind.', 'Look at the log.'] };

function setup(operatorEmail: string) {
  const call = jest.fn<Promise<void>, unknown[]>(async () => undefined);
  const service = {
    settings: { auth: { bearerToken: TOKEN }, operatorEmail },
    broker: { call: jest.fn<Promise<void>, unknown[]>(async () => undefined) },
    logger: { info: jest.fn(), warn: jest.fn() },
    sent: [] as number[]
  };
  const receive = (params = PARAMS) => api.actions.receive.handler.call(service, { params, call });
  return { call, service, receive };
}

describe('operator alerts', () => {
  test('are mailed to the operator', async () => {
    const { call, receive } = setup('operator@pod.example');
    await expect(receive()).resolves.toEqual({ sent: true });
    expect(call).toHaveBeenCalledWith('mail-notifications.operatorAlert', { to: 'operator@pod.example', ...PARAMS });
  });

  test('are only logged without an address', async () => {
    const { call, service, receive } = setup('');
    await expect(receive()).resolves.toEqual({ sent: false });
    expect(call).not.toHaveBeenCalled();
    expect(service.logger.warn).toHaveBeenCalledWith(expect.stringContaining('search-v1 is behind.'));
  });

  test('stop at ten mails an hour', async () => {
    const { call, receive } = setup('operator@pod.example');
    for (let i = 0; i < 10; i += 1) await receive();
    await expect(receive()).rejects.toThrow('Too many alerts');
    expect(call).toHaveBeenCalledTimes(10);
  });

  test('keep a title on one line, since it becomes the mail subject', async () => {
    const { call, receive } = setup('operator@pod.example');
    await receive({ title: 'A\r\nBcc: someone@else.example', lines: ['x'] });
    expect(call.mock.calls[0]![1]).toMatchObject({ title: 'A Bcc: someone@else.example' });
  });

  test('need the internal token', async () => {
    const { service } = setup('');
    await api.started.call(service);
    const { route } = service.broker.call.mock.calls[0]![1] as {
      route: { onBeforeCall: (...args: unknown[]) => void };
    };
    const request = (authorization?: string) => () => route.onBeforeCall({}, {}, { headers: { authorization } });
    expect(request()).toThrow('Unauthorized');
    expect(request(`Bearer ${'e'.repeat(64)}`)).toThrow('Unauthorized');
    expect(request(`Bearer ${TOKEN}`)).not.toThrow();
  });

  test('never put their text into the mail as HTML', async () => {
    const queueMail = jest.fn<Promise<void>, unknown[]>(async () => undefined);
    const ctx = { params: { to: 'operator@pod.example', title: 'T', lines: ['<b>x</b>', 'y'] } };
    await mail.actions.operatorAlert.handler.call({ settings: mail.settings, queueMail }, ctx);
    const payload = queueMail.mock.calls[0]![2] as { to: string; data: Record<string, unknown> };
    expect(payload.to).toBe('operator@pod.example');
    expect(payload.data.content).toBe('<b>x</b>\n\ny');
    expect(payload.data.contentWithBr).toBe('&lt;b&gt;x&lt;/b&gt;<br /><br />y');
  });
});
