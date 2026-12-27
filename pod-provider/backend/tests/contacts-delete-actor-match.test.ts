'use strict';

jest.mock('../config/config.js', () => ({ SHAPE_REPOSITORY_URL: 'https://shapes.example/' }));
jest.mock('@semapps/activitypub', () => ({
  ...jest.requireActual('@semapps/activitypub/dist/constants.js'),
  ActivitiesHandlerMixin: {}
}));
jest.mock('@semapps/ldp', () => ({
  arrayOf: (value: unknown) => (value === undefined || value === null ? [] : Array.isArray(value) ? value : [value]),
  ControlledContainerMixin: {}
}));

const ContactsManagerService = require('../services/contacts/manager.mts').default;

const CAROL = 'https://friendica.example/profile/carol';
const POST = 'https://friendica.example/objects/1';
const match = (activity: unknown, fetcher: (value: unknown) => Promise<unknown>) =>
  ContactsManagerService.activities.deleteActor.match(activity, fetcher);

describe('contacts: a Delete of an actor', () => {
  test('a Delete with an embedded Tombstone is not fetched and does not match', async () => {
    const fetcher = jest.fn();
    const activity = { id: `${POST}/Delete`, type: 'Delete', actor: CAROL, object: { id: POST, type: 'Tombstone' } };
    await expect(match(activity, fetcher)).resolves.toEqual({ match: false, dereferencedActivity: activity });
    expect(fetcher).not.toHaveBeenCalled();
  });

  test('a Delete of a post that can no longer be read does not match and does not throw', async () => {
    const activity = { id: `${POST}/Delete`, type: 'Delete', actor: CAROL, object: POST };
    await expect(match(activity, async () => undefined)).resolves.toMatchObject({ match: false });
  });

  test('a Delete of an actor, by id or embedded, still matches', async () => {
    const byId = { id: `${CAROL}#delete`, type: 'Delete', actor: CAROL, object: CAROL };
    await expect(match(byId, async () => ({ id: CAROL, type: 'Person' }))).resolves.toMatchObject({
      match: true,
      dereferencedActivity: { object: { id: CAROL, type: 'Person' } }
    });
    const embedded = { ...byId, object: { id: CAROL, type: 'Person' } };
    await expect(match(embedded, jest.fn())).resolves.toMatchObject({ match: true });
  });
});
