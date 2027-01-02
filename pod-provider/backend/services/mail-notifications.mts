import { createRequire } from 'node:module';
import path from 'path';
import urlJoin from 'url-join';
import Handlebars from 'handlebars';
import sanitizeHtml from 'sanitize-html';
import MailService from 'moleculer-mail';
import QueueService from 'moleculer-bull';
import { ActivitiesHandlerMixin } from '@semapps/activitypub';
import { arrayOf, isObject } from '@semapps/ldp';
import { mailboxOf } from '../utils/login-of-identity.mts';
import { pickTranslation } from '../utils/mail-language.mts';
import { isUndeliverableEmail } from '../utils/mail-recipient.mts';

// config/config.js and config/transport.js are still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../config/config.js') as {
  QUEUE_SERVICE_URL: string;
  FRONTEND_URL: string;
  FROM_NAME: string;
  FROM_EMAIL: string;
  COLOR_PRIMARY: string;
};
const transport = require('../config/transport.js') as Record<string, unknown>;

/** A notification template: each value a Handlebars string, a map of them by locale, or an array of templates. */
type MailTemplate = Record<string, unknown>;
/** An ActivityPub actor, as activitypub.actor.get answers. */
type ActorDocument = Record<string, unknown>;
/** A mail as queueMail and the send action take it. */
interface MailPayload {
  to: string;
  data: Record<string, unknown>;
  template?: string;
}
/** An action link of a parsed template. */
interface TemplateAction {
  caption: unknown;
  link: string;
}
/** The parts of a Moleculer Context the action and the activity handler use. */
interface MailNotificationsContext {
  params: {
    template: MailTemplate;
    recipientUri: string;
    activity: { actor?: unknown };
    context?: unknown;
    [key: string]: unknown;
  };
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}
/** The parts of an apods:Notification activity the activity handler reads. */
interface NotificationActivity {
  name?: string;
  content?: string;
  url?: unknown;
}
/** A link of an apods:Notification activity. */
interface NotificationLink {
  name?: string;
  href?: string;
}
/** A Bull job of the sendMail queue. */
interface SendMailJob {
  data: MailPayload;
  progress: (percent: number) => void;
}
/** The parts of the service the actions, methods, activity handler, queue and started() use. */
interface MailNotificationsServiceThis {
  settings: {
    frontendUrl: string;
    handlebars: { helpers: Record<string, Handlebars.HelperDelegate> };
    data: Record<string, unknown>;
  };
  logger: { info: (message: string) => void; warn: (message: string) => void };
  actions: {
    send: (payload: MailPayload, opts?: { parentCtx: MailNotificationsContext }) => Promise<unknown>;
  };
  createJob?: (queue: string, name: unknown, payload: MailPayload, opts: Record<string, unknown>) => Promise<unknown>;
  resolveActorUri: (actor: unknown) => string;
  queueMail: (ctx: MailNotificationsContext, title: unknown, payload: MailPayload) => Promise<unknown>;
  parseTemplate: (template: unknown, params: Record<string, unknown>, locale: unknown) => Record<string, unknown>;
}

export const MailNotificationsService = {
  name: 'mail-notifications',
  mixins: [MailService, ActivitiesHandlerMixin, QueueService(CONFIG.QUEUE_SERVICE_URL)],
  settings: {
    frontendUrl: CONFIG.FRONTEND_URL,
    handlebars: {
      helpers: {
        encodeUri: (uri: string) => encodeURIComponent(uri),
        removeHtmlTags: (text: string) => sanitizeHtml(text, { allowedTags: [] }).trim()
      }
    },
    // See moleculer-mail doc https://github.com/moleculerjs/moleculer-addons/tree/master/packages/moleculer-mail
    templateFolder: path.join(import.meta.dirname, '../templates'),
    from: `${CONFIG.FROM_NAME} <${CONFIG.FROM_EMAIL}>`,
    transport,
    data: {
      color: CONFIG.COLOR_PRIMARY
    }
  },
  async started(this: MailNotificationsServiceThis) {
    for (const [name, fn] of Object.entries(this.settings.handlebars.helpers)) {
      this.logger.info(`Registering handlebars helper ${name}`);
      Handlebars.registerHelper(name, fn);
    }
  },
  actions: {
    // Allow local service to send directly notifications without sending a apods:Notification activity
    async notify(this: MailNotificationsServiceThis, ctx: MailNotificationsContext) {
      // context is not a template parameter: it is left out of rest.
      // eslint-disable-next-line @typescript-eslint/no-unused-vars
      const { template, recipientUri, activity, context, ...rest } = ctx.params;

      const account = (await ctx.call('auth.account.findByWebId', { webId: recipientUri })) as { email: string };
      const { to, about } = await mailboxOf(ctx, recipientUri, account);
      const recipient = (await ctx.call('activitypub.actor.get', { actorUri: recipientUri })) as ActorDocument;
      const locale = recipient['schema:knowsLanguage'] || 'en';

      // ActivitiesHandlerMixin may pass a dereferenced actor object to an
      // onReceive handler. SemApps activitypub.actor.get/getProfile require an
      // actor URI, so normalize both legal ActivityPub representations before
      // crossing that service boundary instead of forwarding an object into a
      // string-validated action.
      const emitterUri = this.resolveActorUri(activity.actor);
      const emitter = (await ctx.call('activitypub.actor.get', { actorUri: emitterUri, webId: recipientUri })) as {
        url?: unknown;
      };

      let emitterProfile: unknown = {};
      try {
        emitterProfile = emitter.url
          ? await ctx.call('activitypub.actor.getProfile', { actorUri: emitterUri, webId: recipientUri })
          : {};
      } catch (e) {
        this.logger.warn(`Could not get profile of actor ${emitterUri}`);
      }

      const templateParams = { activity, emitter, emitterProfile, ...rest };

      const values = this.parseTemplate(template, templateParams, locale);
      const title = about ? `@${about}: ${values.title}` : values.title;

      return await this.queueMail(ctx, title, {
        to: to!,
        data: {
          title,
          content: values.content,
          contentWithBr: values.content ? (values.content as string).replace(/\r\n|\r|\n/g, '<br />') : undefined,
          actions: arrayOf(values.actions).map((action: TemplateAction) => ({
            caption: action.caption,
            link: action.link.startsWith('http') ? action.link : urlJoin(this.settings.frontendUrl, action.link)
          })),
          ...this.settings.data
        }
      });
    },
    // A plain mail to the people who run this server (internal-operator-alert-api). Its text is never read as HTML.
    operatorAlert: {
      visibility: 'public',
      async handler(
        this: MailNotificationsServiceThis,
        ctx: MailNotificationsContext & { params: { to: string; title: string; lines: string[] } }
      ) {
        const { to, title, lines } = ctx.params;
        return await this.queueMail(ctx, title, {
          to,
          data: {
            title,
            content: lines.join('\n\n'),
            contentWithBr: lines.map(line => Handlebars.escapeExpression(line)).join('<br /><br />'),
            actions: [],
            ...this.settings.data
          }
        });
      }
    }
  },
  activities: {
    appNotification: {
      match: {
        type: 'apods:Notification'
      },
      async onReceive(
        this: MailNotificationsServiceThis,
        ctx: MailNotificationsContext,
        activity: NotificationActivity,
        recipientUri: string
      ) {
        // TODO Allow to user to disable notifications from given applications
        // if (!(await ctx.call('app-registrations.isRegistered', { appUri: activity.actor, podOwner: recipientUri }))) {
        //   this.logger.warn(`Application ${activity.actor} is not registered by ${recipientUri}`);
        //   return;
        // }

        const account = (await ctx.call('auth.account.findByWebId', { webId: recipientUri })) as { email: string };
        const { to, about } = await mailboxOf(ctx, recipientUri, account);
        const title = about ? `@${about}: ${activity.name}` : activity.name;

        await this.queueMail(ctx, title, {
          to: to!,
          data: {
            title,
            content: activity.content,
            contentWithBr: activity.content ? activity.content.replace(/\r\n|\r|\n/g, '<br />') : undefined,
            actions: arrayOf(activity.url).map((url: NotificationLink) => ({ caption: url.name, link: url.href })),
            ...this.settings.data
          }
        });
      }
    }
  },
  methods: {
    resolveActorUri(actor: unknown) {
      if (typeof actor === 'string' && actor.length > 0) return actor;
      if (actor && typeof actor === 'object') {
        const actorUri = (actor as Record<string, unknown>).id || (actor as Record<string, unknown>)['@id'];
        if (typeof actorUri === 'string' && actorUri.length > 0) return actorUri;
      }
      throw new Error('Notification activity actor must resolve to an ActivityPub actor URI');
    },
    async queueMail(
      this: MailNotificationsServiceThis,
      ctx: MailNotificationsContext,
      title: unknown,
      payload: MailPayload
    ) {
      // Never queue a mail that cannot arrive (a test account's reserved address): it would use the
      // mail quota and bounce. The address itself is not logged.
      if (isUndeliverableEmail(payload.to)) {
        this.logger.info('Mail not sent: the recipient address is a reserved test address');
        return null;
      }
      payload.template = 'single-mail';
      if (this.createJob) {
        return this.createJob('sendMail', title, payload, { removeOnComplete: 10000, removeOnFail: 10000 });
      }
      return await this.actions.send(payload, { parentCtx: ctx });
    },
    parseTemplate(
      this: MailNotificationsServiceThis,
      template: MailTemplate | undefined,
      params: Record<string, unknown>,
      locale: unknown
    ) {
      return (
        template &&
        Object.fromEntries(
          Object.entries(template).map(([key, value]) => {
            if (typeof value === 'string') {
              const compiledValue = Handlebars.compile(value);
              return [key, compiledValue(params)];
            } else if (isObject(value)) {
              // A map by locale. The person's language may have no text here: another one is sent then, not an error.
              const text = pickTranslation(value as Record<string, string>, locale);
              if (!text) throw new Error(`No text found for key ${key}`);
              return [key, Handlebars.compile(text)(params)];
            } else if (Array.isArray(value)) {
              return [key, value.map(v => this.parseTemplate(v, params, locale))];
            }
          }) as [string, unknown][]
        )
      );
    }
  },
  queues: {
    sendMail: {
      name: '*',
      async process(this: MailNotificationsServiceThis, job: SendMailJob) {
        job.progress(0);
        const result = await this.actions.send(job.data);
        job.progress(100);
        return result;
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default MailNotificationsService;
