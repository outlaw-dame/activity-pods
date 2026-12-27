jest.mock('moleculer-mail', () => ({}));
jest.mock('moleculer-bull', () => jest.fn(() => ({})));
jest.mock('@semapps/activitypub', () => ({ ActivitiesHandlerMixin: {} }));
jest.mock('@semapps/ldp', () => ({
  arrayOf: (value: unknown) => (value === undefined || value === null ? [] : Array.isArray(value) ? value : [value]),
  isObject: (value: unknown) => value !== null && typeof value === 'object' && !Array.isArray(value)
}));
jest.mock('../config/config', () => ({
  QUEUE_SERVICE_URL: 'redis://localhost:6379',
  FRONTEND_URL: 'https://pod.example',
  FROM_NAME: 'ActivityPods',
  FROM_EMAIL: 'notifications@pod.example',
  COLOR_PRIMARY: '#000000'
}));
jest.mock('../config/transport', () => ({}));

const { pickTranslation, mailDate, mailLanguage } = require('../utils/mail-language.mts');
const texts = require('../utils/mail-texts.mts');
const { MailNotificationsService } = require('../services/mail-notifications.mts');
const { plcNoticeMail } = require('../services/atproto-plc-identity.service.mts');
const mappings = require('../config/mappings.js');

const LANGUAGES = ['en', 'fr', 'es', 'pt', 'ja'];
const AT = Date.parse('2026-12-27T15:04:05.000Z');

const { parseTemplate } = MailNotificationsService.methods;
const service = { parseTemplate };

beforeAll(() =>
  MailNotificationsService.started.call({
    settings: MailNotificationsService.settings,
    logger: { info: () => undefined }
  })
);
const render = (template: unknown, params: unknown, locale: unknown) =>
  parseTemplate.call(service, template, params, locale);

describe('pickTranslation', () => {
  const greeting = { en: 'Hello', fr: 'Bonjour', es: 'Hola' };

  it('takes the language, or the base language of a regional tag', () => {
    expect(pickTranslation(greeting, 'fr')).toBe('Bonjour');
    expect(pickTranslation(greeting, 'es-MX')).toBe('Hola');
    expect(pickTranslation(greeting, 'FR_ca')).toBe('Bonjour');
  });

  it('takes the first language it has out of several', () => {
    expect(pickTranslation(greeting, ['de', 'es'])).toBe('Hola');
  });

  it('falls back to English, then to any text', () => {
    expect(pickTranslation(greeting, 'de')).toBe('Hello');
    expect(pickTranslation(greeting, undefined)).toBe('Hello');
    expect(pickTranslation({ fr: 'Bonjour' }, 'de')).toBe('Bonjour');
    expect(pickTranslation({}, 'de')).toBeUndefined();
  });
});

describe('mailDate', () => {
  it('writes the date in the language, in UTC', () => {
    expect(mailDate(AT, 'en')).toBe('Sun, 27 Dec 2026 15:04:05 GMT');
    expect(mailDate(AT, 'fr')).toMatch(/27 décembre 2026.*15:04 UTC$/);
    expect(mailDate(AT, 'es')).toMatch(/27 de diciembre de 2026.*15:04 UTC$/);
    expect(mailDate(AT, 'pt')).toMatch(/27 de dezembro de 2026.*15:04 UTC$/);
    expect(mailDate(AT, 'ja')).toMatch(/2026年12月27日.*15:04 UTC$/);
  });
});

describe('mailLanguage', () => {
  it("reads the person's language, and never fails", async () => {
    expect(await mailLanguage({ call: async () => ({ 'schema:knowsLanguage': 'es' }) }, 'https://pod/a')).toBe('es');
    expect(await mailLanguage({ call: async () => ({}) }, 'https://pod/a', 'fr')).toBe('fr');
    const failing = {
      call: async () => {
        throw new Error('down');
      }
    };
    expect(await mailLanguage(failing, 'https://pod/a')).toBe('en');
  });
});

describe('account mails', () => {
  const event = (kind: string) => ({
    canonicalAccountId: 'https://pod/a',
    did: 'did:plc:abc',
    kind,
    confirmedAt: '2026-12-27T15:04:05.000Z',
    transition: { purpose: 'commit', endpoint: 'https://pds.example', handle: 'a.example' }
  });
  const kinds = [
    'genesis',
    'add-recovery-key',
    'append-user-key',
    'replace-recovery-key',
    'rotate-provider-key',
    'move-pds',
    'update-handle',
    'publish-kem-key',
    'tombstone',
    'something-new'
  ];
  const summary = {
    period: { start: '2026-12-01T00:00:00.000Z', end: '2027-01-01T00:00:00.000Z' },
    filters: { active: 2, total: 3, actions: { hide: 1, warn: 1, filter: 0 } },
    mutes: { total: 4 },
    blocks: { total: 5 }
  };
  const strikes = [
    'moderation.post.removed',
    'moderation.space.hidden',
    'moderation.space.shown',
    'moderation.appeal.upheld',
    'moderation.appeal.upheld.space',
    'moderation.appeal.rejected'
  ];
  const mails: [string, { title: Record<string, string>; content: Record<string, string> }][] = [
    ['passkey added', texts.passkeyMail('added', AT)],
    ['passkey removed', texts.passkeyMail('removed', AT)],
    ['app password added', texts.appPasswordMail('added', AT)],
    ['app password removed', texts.appPasswordMail('removed', AT)],
    ['verification code', texts.verificationCodeMail('123456', 10, 'Paper')],
    ['password reset', texts.passwordResetMail('ana', 'https://pod/login?token=x')],
    ['identity code', texts.identityCodeMail('did:plc:abc', 'ABCDE-FGHIJ', 60)],
    ['moderation summary', texts.moderationSummaryMail(summary)],
    ...strikes.map((strike): [string, never] => [strike, texts.strikeMail(strike) as never]),
    ...kinds.map((kind): [string, never] => [`identity: ${kind}`, plcNoticeMail(event(kind), 'confirmed') as never]),
    ['identity: signed', plcNoticeMail(event('move-pds'), 'signed')],
    ['identity: failed', plcNoticeMail(event('move-pds'), 'failed')]
  ];

  it.each(mails)('%s has every language, each its own text', (_name, mail) => {
    for (const part of [mail.title, mail.content]) {
      expect(Object.keys(part).sort()).toEqual([...LANGUAGES].sort());
      expect(new Set(Object.values(part)).size).toBe(LANGUAGES.length);
      expect(Object.values(part).join()).not.toMatch(/undefined|Invalid Date/);
    }
  });

  it('escapes what a person wrote and never runs it as a template', () => {
    const params = { name: '<b>{{activity.actor}}</b>', activity: { actor: 'https://pod/a' } };
    const { title, content } = render(texts.appPasswordMail('added', AT), params, 'es');
    expect(title).toBe('Se añadió una contraseña de aplicación a tu cuenta');
    expect(content).toContain('«&lt;b&gt;{{activity.actor}}&lt;/b&gt;»');
    expect(content).not.toContain('<b>');
  });

  it("adds the moderator's reason only when there is one", () => {
    const mail = texts.strikeMail('moderation.post.removed');
    expect(render(mail, { strikeReason: 'spam' }, 'fr').content).toMatch(/\n\nMotif : spam$/);
    expect(render(mail, {}, 'fr').content).not.toContain('Motif');
  });

  it('are sent in English to a person whose language has no text', () => {
    expect(render(texts.passkeyMail('added', AT), {}, 'de').title).toBe('A passkey was added to your account');
  });
});

describe('contact mails', () => {
  it.each(Object.entries(mappings) as [string, Record<string, unknown>][])(
    '%s speaks every language',
    (_name, mapping) => {
      const params = { activity: {}, emitter: { id: 'https://pod/a' }, emitterProfile: { 'vcard:given-name': 'Ana' } };
      const titles = LANGUAGES.map(locale => render(mapping, params, locale).title);
      expect(new Set(titles).size).toBe(LANGUAGES.length);
      expect(render(mapping, params, 'es').actions[0].caption).toBe('Ver');
    }
  );
});
