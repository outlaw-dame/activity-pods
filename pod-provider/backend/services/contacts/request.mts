import { createRequire } from 'node:module';
import { ACTIVITY_TYPES, ACTOR_TYPES, ActivitiesHandlerMixin, OBJECT_TYPES, matchActivity } from '@semapps/activitypub';
import { arrayOf } from '@semapps/ldp';
// eslint-disable-next-line @typescript-eslint/no-unused-vars -- imported as before, though unused
import { MIME_TYPES } from '@semapps/mime-types';
import moleculer from 'moleculer';
import {
  isEnabled as isActorBindingEnabled,
  idOf,
  isOnActorPod,
  inboundIdRefusalReason,
  names,
  namesOnly
} from '../../lib/actor-binding.mts';

/** The parts of a contact request activity, or of an activity about one, the handlers read. */
interface ContactActivity {
  id?: string;
  actor?: unknown;
  to?: unknown;
  target?: unknown;
  capability?: unknown;
  context?: unknown;
  object: ContactActivity;
}
/** An ActivityPub actor or a stored activity, as the actions the handlers call answer it. */
type ApDocument = Record<string, unknown>;
/** The parts of a Moleculer Context the action, the activity handlers and the methods use. */
interface ContactRequestContext {
  params: { dataset?: unknown };
  call: <T = unknown>(action: string, params: Record<string, unknown>) => Promise<T>;
}
/** The parts of the service the lifecycle handler, the action, the activity handlers and the methods use. */
interface ContactRequestServiceThis {
  settings: {
    contactsCollectionOptions: Record<string, unknown>;
    contactRequestsCollectionOptions: Record<string, unknown>;
    rejectedContactsCollectionOptions: Record<string, unknown>;
  };
  broker: { call: (action: string, params: Record<string, unknown>) => Promise<unknown> };
  logger: { warn: (message: string, detail: Record<string, unknown>) => void };
  acceptedRequestRefusalReason: (
    ctx: ContactRequestContext,
    activity: ContactActivity,
    emitter: ApDocument,
    emitterUri: string
  ) => Promise<string | null>;
  answeredRequestRefusalReason: (
    ctx: ContactRequestContext,
    activity: ContactActivity,
    recipientUri: string
  ) => Promise<string | null>;
}

// config/patterns.js and config/mappings.js are still CommonJS.
const require = createRequire(import.meta.url);
const { CONTACT_REQUEST, ACCEPT_CONTACT_REQUEST, REJECT_CONTACT_REQUEST, IGNORE_CONTACT_REQUEST } =
  require('../../config/patterns.js') as Record<string, Record<string, unknown>>;
const { CONTACT_REQUEST_MAPPING, ACCEPT_CONTACT_REQUEST_MAPPING, AUTO_ACCEPTED_CONTACT_REQUEST_MAPPING } =
  require('../../config/mappings.js') as Record<string, Record<string, unknown>>;
const { MoleculerError } = moleculer.Errors;

export const ContactRequestService = {
  name: 'contacts.request',
  mixins: [ActivitiesHandlerMixin],
  settings: {
    contactsCollectionOptions: {
      path: '/contacts',
      attachToTypes: [ACTOR_TYPES.PERSON],
      attachPredicate: 'http://activitypods.org/ns/core#contacts',
      ordered: false,
      dereferenceItems: false,
      permissions: {} // This collection is only visible by the Pod owner
    },
    contactRequestsCollectionOptions: {
      path: '/contact-requests',
      attachToTypes: [ACTOR_TYPES.PERSON],
      attachPredicate: 'http://activitypods.org/ns/core#contactRequests',
      ordered: false,
      dereferenceItems: true,
      permissions: {} // This collection is only visible by the Pod owner
    },
    rejectedContactsCollectionOptions: {
      path: '/rejected-contacts',
      attachToTypes: [ACTOR_TYPES.PERSON],
      attachPredicate: 'http://activitypods.org/ns/core#rejectedContacts',
      ordered: false,
      dereferenceItems: false,
      permissions: {} // This collection is only visible by the Pod owner
    }
  },
  dependencies: ['activitypub.collections-registry', 'webacl'],
  async started(this: ContactRequestServiceThis) {
    await this.broker.call('activitypub.collections-registry.register', this.settings.contactsCollectionOptions);
    await this.broker.call('activitypub.collections-registry.register', this.settings.contactRequestsCollectionOptions);
    await this.broker.call(
      'activitypub.collections-registry.register',
      this.settings.rejectedContactsCollectionOptions
    );
  },
  actions: {
    async updateCollectionsOptions(this: ContactRequestServiceThis, ctx: ContactRequestContext) {
      const { dataset } = ctx.params;
      await ctx.call('activitypub.collections-registry.updateCollectionsOptions', {
        collection: this.settings.contactsCollectionOptions,
        dataset
      });
      await ctx.call('activitypub.collections-registry.updateCollectionsOptions', {
        collection: this.settings.contactRequestsCollectionOptions,
        dataset
      });
      await ctx.call('activitypub.collections-registry.updateCollectionsOptions', {
        collection: this.settings.rejectedContactsCollectionOptions,
        dataset
      });
    }
  },
  activities: {
    contactRequest: {
      match: CONTACT_REQUEST,

      async onEmit(
        this: ContactRequestServiceThis,
        ctx: ContactRequestContext,
        activity: ContactActivity,
        emitterUri: string
      ) {
        // Add the user to the contacts WebACL group so he can see my profile
        for (const targetUri of arrayOf(activity.target)) {
          await ctx.call('webacl.group.addMember', {
            groupSlug: `${new URL(emitterUri).pathname}/contacts`,
            memberUri: targetUri,
            webId: emitterUri
          });
        }
      },
      async onReceive(
        this: ContactRequestServiceThis,
        ctx: ContactRequestContext,
        activity: ContactActivity,
        recipientUri: string
      ) {
        // Contact requests with capabilities are assumed to be coming from invite links. Those are handled separately below.
        if (activity.capability) return;

        // Only a request addressed to this user is theirs to accept (a copy delivered to someone else is ignored).
        if (isActorBindingEnabled() && !names(activity.target, recipientUri)) {
          this.logger.warn('[contacts] ignored a contact request that is not addressed to its recipient', {
            activity: idOf(activity),
            recipient: recipientUri
          });
          return;
        }

        const recipient = await ctx.call<ApDocument>('activitypub.actor.get', { actorUri: recipientUri });

        // If the actor is already in my contacts, ignore this request (may happen for automatic post-event requests)
        if (
          await ctx.call('activitypub.collection.includes', {
            collectionUri: recipient['apods:contacts'],
            itemUri: activity.actor
          })
        ) {
          return;
        }

        // If the request was already rejected, reject it again
        if (
          await ctx.call('activitypub.collection.includes', {
            collectionUri: recipient['apods:rejectedContacts'],
            itemUri: activity.actor
          })
        ) {
          await ctx.call('activitypub.outbox.post', {
            collectionUri: recipient.outbox,
            type: ACTIVITY_TYPES.REJECT,
            actor: recipient.id,
            object: activity.id,
            to: activity.actor
          });
          return;
        }

        // Check that a request by the same actor is not already waiting (if so, ignore it)
        const collection = await ctx.call<ApDocument | null | undefined>('activitypub.collection.get', {
          resourceUri: recipient['apods:contactRequests'],
          webId: recipientUri
        });
        if (
          collection &&
          arrayOf(collection.items).length > 0 &&
          arrayOf(collection.items).find((a: ApDocument) => a.actor === activity.actor)
        ) {
          return;
        }

        await ctx.call('activitypub.collection.add', {
          collectionUri: recipient['apods:contactRequests'],
          item: activity
        });

        await ctx.call('mail-notifications.notify', {
          template: CONTACT_REQUEST_MAPPING,
          recipientUri,
          activity,
          context: activity.id
        });
      }
    },
    inviteLinkContactRequest: {
      match: CONTACT_REQUEST,
      // eslint-disable-next-line @typescript-eslint/no-unused-vars -- the generator is passed the activity too
      async capabilityGrantMatchFnGenerator({ recipientUri, activity }: { recipientUri: string; activity: unknown }) {
        // Generate a function that is called on each ActivityGrant of the activity's capability.

        return async (grant: unknown) => {
          // Verify that the recipient issued the grant with the following structure.
          const { match } = await matchActivity(
            {
              type: ACTIVITY_TYPES.OFFER,
              to: recipientUri,
              target: recipientUri,
              object: {
                type: ACTIVITY_TYPES.ADD,
                object: {
                  type: OBJECT_TYPES.PROFILE
                }
              }
            },
            grant,
            (uri: string) => ({ id: uri }) // The URIs here are not resolved further.
          );
          return match;
        };
      },

      async onReceive(
        this: ContactRequestServiceThis,
        ctx: ContactRequestContext,
        activity: ContactActivity,
        recipientUri: string
      ) {
        const recipient = await ctx.call<ApDocument>('activitypub.actor.get', { actorUri: recipientUri });

        // If the actor is already in my contacts, ignore this request (may happen for automatic post-event requests)
        if (
          await ctx.call('activitypub.collection.includes', {
            collectionUri: recipient['apods:contacts'],
            itemUri: activity.actor
          })
        ) {
          return;
        }

        // If the request was already rejected, reject it again
        if (
          await ctx.call('activitypub.collection.includes', {
            collectionUri: recipient['apods:rejectedContacts'],
            itemUri: activity.actor
          })
        ) {
          await ctx.call('activitypub.outbox.post', {
            collectionUri: recipient.outbox,
            type: ACTIVITY_TYPES.REJECT,
            actor: recipient.id,
            object: activity.id,
            to: activity.actor
          });
          return;
        }

        // File the request as received, like any other, so that accepting it is accepting a request this user
        // received (acceptContactRequest checks it, then removes it from the contact requests).
        await ctx.call('activitypub.collection.add', {
          collectionUri: recipient['apods:contactRequests'],
          item: activity
        });

        // Send the accept.
        await ctx.call('activitypub.outbox.post', {
          collectionUri: recipient.outbox,
          type: ACTIVITY_TYPES.ACCEPT,
          actor: recipient.id,
          object: activity.id,
          to: activity.actor
        });

        // Notify about auto-accept.
        await ctx.call('mail-notifications.notify', {
          template: AUTO_ACCEPTED_CONTACT_REQUEST_MAPPING,
          recipientUri,
          activity,
          context: activity.id
        });

        return;
      }
    },
    acceptContactRequest: {
      match: ACCEPT_CONTACT_REQUEST,
      async onEmit(
        this: ContactRequestServiceThis,
        ctx: ContactRequestContext,
        activity: ContactActivity,
        emitterUri: string
      ) {
        const emitter = await ctx.call<ApDocument>('activitypub.actor.get', { actorUri: emitterUri });

        if (isActorBindingEnabled()) {
          const reason = await this.acceptedRequestRefusalReason(ctx, activity, emitter, emitterUri);
          if (reason) {
            this.logger.warn(`[contacts] refused to accept a contact request: ${reason}`, {
              activity: idOf(activity),
              request: idOf(activity.object),
              emitter: emitterUri
            });
            throw new MoleculerError(
              `Cannot accept this contact request: ${reason}`,
              403,
              'CONTACT_REQUEST_NOT_RECEIVED'
            );
          }
        }

        // 1. Add the other actor to the contacts WebACL group so he can see my profile
        await ctx.call('webacl.group.addMember', {
          groupSlug: `${new URL(emitterUri).pathname}/contacts`,
          memberUri: activity.to,
          webId: emitterUri
        });

        // 2. Cache the other actor's profile
        await ctx.call('ldp.remote.store', {
          resource: activity.object.object.object,
          webId: emitterUri
        });

        // 3. Attach the other actor's profile to my profiles container
        await ctx.call('profiles.profile.attach', {
          resourceUri: activity.object.object.object.id,
          webId: emitterUri
        });

        // 4. Add the other actor to my contacts list
        await ctx.call('activitypub.collection.add', {
          collectionUri: emitter['apods:contacts'],
          item: activity.object.actor
        });

        // 5. Remove the activity from my contact requests
        await ctx.call('activitypub.collection.remove', {
          collectionUri: emitter['apods:contactRequests'],
          item: activity.object.id
        });
      },
      async onReceive(
        this: ContactRequestServiceThis,
        ctx: ContactRequestContext,
        activity: ContactActivity,
        recipientUri: string
      ) {
        if (isActorBindingEnabled()) {
          const reason = await this.answeredRequestRefusalReason(ctx, activity, recipientUri);
          if (reason) {
            this.logger.warn(`[contacts] ignored an Accept of a contact request: ${reason}`, {
              activity: idOf(activity),
              request: idOf(activity.object),
              sender: idOf(activity.actor),
              recipient: recipientUri
            });
            return;
          }
        }

        const emitter = await ctx.call<ApDocument>('activitypub.actor.get', { actorUri: activity.actor });
        const recipient = await ctx.call<ApDocument>('activitypub.actor.get', { actorUri: recipientUri });

        // Cache the other actor's profile (it should be visible now)
        await ctx.call('ldp.remote.store', {
          resourceUri: emitter.url,
          webId: recipientUri
        });

        // Attach the other actor's profile to my profiles container
        await ctx.call('profiles.profile.attach', {
          resourceUri: emitter.url,
          webId: recipientUri
        });

        // Add the other actor to my contacts list
        await ctx.call('activitypub.collection.add', {
          collectionUri: recipient['apods:contacts'],
          item: emitter.id
        });

        // If the contact request was automatically accepted, or if the initial
        // request had a context (case for attendees matcher), don't send a notification
        if (!activity.capability && !activity.object.context) {
          await ctx.call('mail-notifications.notify', {
            template: ACCEPT_CONTACT_REQUEST_MAPPING,
            recipientUri,
            activity,
            context: activity.id
          });
        }
      }
    },
    ignoreContactRequest: {
      match: IGNORE_CONTACT_REQUEST,
      async onEmit(
        this: ContactRequestServiceThis,
        ctx: ContactRequestContext,
        activity: ContactActivity,
        emitterUri: string
      ) {
        const emitter = await ctx.call<ApDocument>('activitypub.actor.get', { actorUri: emitterUri });

        // Remove the activity from my contact requests
        await ctx.call('activitypub.collection.remove', {
          collectionUri: emitter['apods:contactRequests'],
          item: activity.object.id
        });
      },
      async onReceive(
        this: ContactRequestServiceThis,
        ctx: ContactRequestContext,
        activity: ContactActivity,
        recipientUri: string
      ) {
        // Remove the user from the contacts WebACL group so he can't see my profile anymore
        await ctx.call('webacl.group.removeMember', {
          groupSlug: `${new URL(recipientUri).pathname}/contacts`,
          memberUri: activity.actor,
          webId: recipientUri
        });
      }
    },
    rejectContactRequest: {
      match: REJECT_CONTACT_REQUEST,
      async onEmit(
        this: ContactRequestServiceThis,
        ctx: ContactRequestContext,
        activity: ContactActivity,
        emitterUri: string
      ) {
        const emitter = await ctx.call<ApDocument>('activitypub.actor.get', { actorUri: emitterUri });

        // Add the actor to my rejected contacts list
        await ctx.call('activitypub.collection.add', {
          collectionUri: emitter['apods:rejectedContacts'],
          item: activity.object.actor
        });

        // Remove the activity from my contact requests
        await ctx.call('activitypub.collection.remove', {
          collectionUri: emitter['apods:contactRequests'],
          item: activity.object.id
        });
      },
      async onReceive(
        this: ContactRequestServiceThis,
        ctx: ContactRequestContext,
        activity: ContactActivity,
        recipientUri: string
      ) {
        // Remove the emitter from the contacts WebACL group so he can't see the recipient's profile anymore
        await ctx.call('webacl.group.removeMember', {
          groupSlug: `${new URL(recipientUri).pathname}/contacts`,
          memberUri: activity.actor,
          webId: recipientUri
        });
      }
    }
  },
  methods: {
    /**
     * Why the emitter may not accept the contact request its Accept names, or null when it may: the request
     * must be one the emitter received (filed in their contact requests when it reached their inbox), addressed
     * to them, and the Accept must go to the actor who made it (who is then added to the emitter's contacts).
     * The request is read as the emitter's Pod stored it, never as the Accept describes it.
     */
    async acceptedRequestRefusalReason(
      ctx: ContactRequestContext,
      activity: ContactActivity,
      emitter: ApDocument,
      emitterUri: string
    ) {
      const requestId = idOf(activity.object);
      if (!requestId) return 'the accepted request has no id';
      const contactRequestsUri = emitter && emitter['apods:contactRequests'];
      if (!contactRequestsUri) return 'the emitter has no contact requests';

      let received: unknown;
      let stored: ApDocument | null | undefined;
      try {
        received = await ctx.call('activitypub.collection.includes', {
          collectionUri: contactRequestsUri,
          itemUri: requestId
        });
        // The copy the emitter's inbox stored, or, for an invite-link request accepted while it is being received
        // (before the inbox stores it), the request as its own server serves it.
        stored = received
          ? await ctx.call<ApDocument | null | undefined>('ldp.remote.get', {
              resourceUri: requestId,
              webId: emitterUri
            })
          : null;
      } catch (error) {
        return `the request could not be looked up (${error && (error as Error).message})`;
      }
      if (!received) return 'the request was not received by the emitter';
      if (!stored || typeof stored !== 'object') return 'the request is not stored on the emitter Pod';

      const requesterUri = idOf(stored.actor);
      if (!requesterUri) return 'the request has no actor';
      if (inboundIdRefusalReason(requestId, requesterUri, { localOrigin: new URL(emitterUri).origin })) {
        return "the request is not on its actor's server";
      }
      if (!names(stored.target, emitterUri)) return 'the request is not addressed to the emitter';
      if (!namesOnly(activity.object.actor || requesterUri, requesterUri)) {
        return 'the accepted request names another actor than the stored one';
      }
      if (!namesOnly(activity.to, requesterUri)) return 'the Accept is not addressed to the actor who made the request';
      return null;
    },

    /**
     * Why an Accept of a contact request, received by `recipientUri`, must be ignored, or null when it may be
     * honoured: the request must be one the recipient sent (stored on their Pod, by them) to the Accept's sender.
     */
    async answeredRequestRefusalReason(ctx: ContactRequestContext, activity: ContactActivity, recipientUri: string) {
      const senderUri = idOf(activity.actor);
      const requestId = idOf(activity.object);
      if (!senderUri) return 'the Accept has no actor';
      if (!requestId) return 'the accepted request has no id';
      if (!isOnActorPod(requestId, recipientUri)) return 'the accepted request was not sent from the recipient Pod';

      let stored: ApDocument | null | undefined;
      try {
        stored = await ctx.call<ApDocument | null | undefined>('activitypub.activity.get', {
          resourceUri: requestId,
          webId: 'system'
        });
      } catch (error) {
        return `the request could not be read on the recipient Pod (${error && (error as Error).message})`;
      }
      if (!stored || typeof stored !== 'object') return 'the request is not stored on the recipient Pod';
      if (!namesOnly(stored.actor, recipientUri)) return 'the request was not sent by the recipient';
      if (!names(stored.target, senderUri)) return 'the request was not addressed to the sender';
      return null;
    }
  }
};

// Moleculer's service loader reads the default export.
export default ContactRequestService;
