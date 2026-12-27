import { createRequire } from 'node:module';
import urlJoin from 'url-join';
import { ControlledContainerMixin, arrayOf } from '@semapps/ldp';
import { ACTIVITY_TYPES, OBJECT_TYPES, ActivitiesHandlerMixin } from '@semapps/activitypub';

// config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../../config/config.js') as { SHAPE_REPOSITORY_URL: string };

/** The parts of a Moleculer Context the activity handlers use. */
interface MessageContext {
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}
/** The parts of a Create activity of a Note the handlers read. */
interface NoteActivity {
  to?: unknown;
  cc?: unknown;
  object: { id?: string };
}

// Polls (as:Question) are stored with notes, so a Pod can post one. Pods made
// before polls were accepted get the type added to their type registration
// once, the first time the provider starts with this version.
const ACCEPTED_TYPES = ['as:Note', 'as:Question'];
const TYPES_BOOTSTRAP_MARKER = 'urn:activitypods:migration:message-container-types-v1';

/** The parts of the service the type backfill uses. */
interface MessageServiceThis {
  broker: {
    call: <T = unknown>(action: string, params?: Record<string, unknown>) => Promise<T>;
    waitForServices: (names: string[]) => Promise<unknown>;
  };
  actions: { getContainerUri: (params: { webId: string }) => Promise<string> };
  logger: { info: (...args: unknown[]) => void; warn: (...args: unknown[]) => void };
  backfillTypeRegistrations: () => Promise<void>;
}

const PUBLIC_ADDRESSES = new Set(['https://www.w3.org/ns/activitystreams#Public', 'as:Public', 'Public']);

/** The `to` recipients of a Note that are actors to add to the emitter's contacts group. */
export function contactCandidates(activity: NoteActivity, emitterUri: string): string[] {
  const own = new Set([emitterUri, `${emitterUri}/followers`, `${emitterUri}/following`]);
  const out = new Set<string>();
  for (const target of arrayOf(activity.to)) {
    if (typeof target !== 'string' || !/^https?:\/\//u.test(target)) continue;
    if (PUBLIC_ADDRESSES.has(target) || own.has(target)) continue;
    out.add(target);
  }
  return [...out];
}

/**
 * Whether a received Note should email its recipient as a message: only when the recipient is in `to`
 * and the Note is not public. A public or unlisted post that mentions someone is read in the feed; some
 * servers (Pleroma, Akkoma) put mentions in `to`, so `to` alone does not make a post a direct message.
 */
export function isDirectMessageTo(activity: NoteActivity, recipientUri: string): boolean {
  if (!arrayOf(activity.to).includes(recipientUri)) return false;
  return ![...arrayOf(activity.to), ...arrayOf(activity.cc)].some(
    target => typeof target === 'string' && PUBLIC_ADDRESSES.has(target)
  );
}

export const ContactsMessageService = {
  name: 'contacts.message',
  mixins: [ControlledContainerMixin, ActivitiesHandlerMixin],
  settings: {
    // The path is given because it is no longer derived from one accepted type;
    // it is the path SemApps derived for as:Note, so existing Pods keep their container.
    path: '/as/note',
    acceptedTypes: ACCEPTED_TYPES,
    shapeTreeUri: urlJoin(CONFIG.SHAPE_REPOSITORY_URL, 'shapetrees/as/Note'),
    permissions: {},
    newResourcesPermissions: {},
    typeIndex: 'public'
  },
  started(this: MessageServiceThis) {
    // In the background, so a provider with many Pods starts at once.
    this.backfillTypeRegistrations().catch(error =>
      this.logger.warn('[contacts.message] type registration backfill failed', {
        error: error instanceof Error ? error.message : String(error)
      })
    );
  },
  methods: {
    async backfillTypeRegistrations(this: MessageServiceThis) {
      await this.broker.waitForServices(['triplestore', 'auth.account', 'type-registrations']);
      const markerRows = await this.broker.call('triplestore.query', {
        query: `ASK { <${TYPES_BOOTSTRAP_MARKER}> <http://activitypods.org/ns/core#completed> true }`,
        accept: 'application/json',
        dataset: 'settings',
        webId: 'system'
      });
      if (markerRows === true) return;

      const accounts = await this.broker.call<{ webId?: string }[]>('auth.account.find');
      let failures = 0;
      for (const { webId } of accounts || []) {
        if (!webId) continue;
        try {
          // Idempotent: one read when the registration already lists every type.
          await this.broker.call('type-registrations.register', {
            types: ACCEPTED_TYPES,
            containerUri: await this.actions.getContainerUri({ webId }),
            webId
          });
        } catch (error) {
          failures += 1;
          this.logger.warn('[contacts.message] type registration backfill skipped for actor', {
            webId,
            error: error instanceof Error ? error.message : String(error)
          });
        }
      }

      if (failures === 0) {
        await this.broker.call('triplestore.update', {
          query: `INSERT DATA { <${TYPES_BOOTSTRAP_MARKER}> <http://activitypods.org/ns/core#completed> true }`,
          dataset: 'settings',
          webId: 'system'
        });
        this.logger.info('[contacts.message] type registrations list every accepted type');
      }
    }
  },
  activities: {
    createNote: {
      match: {
        type: ACTIVITY_TYPES.CREATE,
        object: {
          type: OBJECT_TYPES.NOTE
        }
      },
      async onEmit(ctx: MessageContext, activity: NoteActivity, emitterUri: string) {
        // Ensure the recipients are in the contacts WebACL group of the emitter so they can see their profile
        // (and answer them). Only actors: the public address and the emitter's own collections are not
        // members (upstream added them, one write each, to every public or followers-only post). A recipient
        // who is a member already costs an ASK, not a write (write cut 3).
        const groupSlug = new URL(emitterUri).pathname + '/contacts';
        for (const targetUri of contactCandidates(activity, emitterUri)) {
          const isMember = await ctx.call('webacl.group.isMember', { groupSlug, memberId: targetUri, webId: 'system' });
          if (isMember === true) continue;
          await ctx.call('webacl.group.addMember', {
            groupSlug,
            memberUri: targetUri,
            webId: emitterUri
          });
        }
      },
      async onReceive(ctx: MessageContext, activity: NoteActivity, recipientUri: string) {
        // Only direct messages are emailed: not posts sent through a followers list, CCed or public.
        // Otherwise we may get dozens of messages from Mastodon actors, which should be read on Mastopod feed
        if (isDirectMessageTo(activity, recipientUri)) {
          return await ctx.call('mail-notifications.notify', {
            template: {
              title: {
                en: `{{#if activity.object.summary}}{{{activity.object.summary}}}{{else}}{{#if emitterProfile.vcard:given-name}}{{{emitterProfile.vcard:given-name}}}{{else}}{{{emitter.name}}}{{/if}} sent you a message{{/if}}`,
                fr: `{{#if activity.object.summary}}{{{activity.object.summary}}}{{else}}{{#if emitterProfile.vcard:given-name}}{{{emitterProfile.vcard:given-name}}}{{else}}{{{emitter.name}}}{{/if}} vous a envoyé un message{{/if}}`,
                es: `{{#if activity.object.summary}}{{{activity.object.summary}}}{{else}}{{#if emitterProfile.vcard:given-name}}{{{emitterProfile.vcard:given-name}}}{{else}}{{{emitter.name}}}{{/if}} te envió un mensaje{{/if}}`,
                pt: `{{#if activity.object.summary}}{{{activity.object.summary}}}{{else}}{{#if emitterProfile.vcard:given-name}}{{{emitterProfile.vcard:given-name}}}{{else}}{{{emitter.name}}}{{/if}} enviou uma mensagem para você{{/if}}`,
                ja: `{{#if activity.object.summary}}{{{activity.object.summary}}}{{else}}{{#if emitterProfile.vcard:given-name}}{{{emitterProfile.vcard:given-name}}}{{else}}{{{emitter.name}}}{{/if}}さんからメッセージが届きました{{/if}}`
              },
              content: '{{removeHtmlTags activity.object.content}}',
              actions: [
                {
                  caption: {
                    en: 'Reply',
                    fr: 'Répondre',
                    es: 'Responder',
                    pt: 'Responder',
                    ja: '返信'
                  },
                  link: '/network/{{encodeUri emitter.id}}'
                }
              ]
            },
            recipientUri,
            activity,
            context: activity.object.id
          });
        }
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default ContactsMessageService;
