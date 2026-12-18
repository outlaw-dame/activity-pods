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
  object: { id?: string };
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

export const ContactsMessageService = {
  name: 'contacts.message',
  mixins: [ControlledContainerMixin, ActivitiesHandlerMixin],
  settings: {
    acceptedTypes: ['as:Note'],
    shapeTreeUri: urlJoin(CONFIG.SHAPE_REPOSITORY_URL, 'shapetrees/as/Note'),
    permissions: {},
    newResourcesPermissions: {},
    typeIndex: 'public'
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
        // For now, only send notification for direct messages (not sent through followers list, nor CCed)
        // Otherwise we may get dozens of messages from Mastodon actors, which should be read on Mastopod feed
        if (arrayOf(activity.to).includes(recipientUri)) {
          return await ctx.call('mail-notifications.notify', {
            template: {
              title: {
                en: `{{#if activity.object.summary}}{{{activity.object.summary}}}{{else}}{{#if emitterProfile.vcard:given-name}}{{{emitterProfile.vcard:given-name}}}{{else}}{{{emitter.name}}}{{/if}} sent you a message{{/if}}`,
                fr: `{{#if activity.object.summary}}{{{activity.object.summary}}}{{else}}{{#if emitterProfile.vcard:given-name}}{{{emitterProfile.vcard:given-name}}}{{else}}{{{emitter.name}}}{{/if}} vous a envoyé un message{{/if}}`
              },
              content: '{{removeHtmlTags activity.object.content}}',
              actions: [
                {
                  caption: {
                    en: 'Reply',
                    fr: 'Répondre'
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
