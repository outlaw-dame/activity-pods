/**
 * Where a Pod keeps the objects of end-to-end encrypted direct messages (MLS in ActivityPub, see
 * lib/mls-activitypub.mts). Both are ordinary containers of the Pod, so they move with it.
 *  - MLS messages (PrivateMessage, PublicMessage, Welcome, GroupInfo) the actor's devices send: opaque
 *    ciphertext, readable by the owner only. Recipients get their copy by delivery, as with any activity.
 *  - KeyPackages the actor's devices publish: public, since others read them to add the actor to a group.
 *
 * The type index registration is what lets activitypub.object.process find the container when a device posts
 * Create{PrivateMessage} or Create{KeyPackage} to the outbox.
 */
export const MLS_MESSAGES_SERVICE = 'mls.message-objects';
export const MLS_MESSAGES_PATH = '/mls-messages';
export const MLS_MESSAGES_TYPES = ['mls:PrivateMessage', 'mls:PublicMessage', 'mls:Welcome', 'mls:GroupInfo'];

export const MLS_KEY_PACKAGES_SERVICE = 'mls.key-package-objects';
export const MLS_KEY_PACKAGES_PATH = '/mls-key-packages';
export const MLS_KEY_PACKAGES_TYPES = ['mls:KeyPackage'];
