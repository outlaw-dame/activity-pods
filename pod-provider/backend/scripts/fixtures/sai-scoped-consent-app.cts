'use strict';
// Disposable HTTPS app document for the selected-resource owner proof.
// The original group-only enrollment fixture stays byte-for-byte unchanged.
const I = 'http://www.w3.org/ns/solid/interop#';
const ACL = 'http://www.w3.org/ns/auth/acl#';
const ref = (value: string) => ({ '@id': value });
const profileTree = 'https://shapes.activitypods.org/shapetrees/as/Profile';
function createScopedConsentFixture(port: number, originalAppDocument: string) {
  if (port !== 3443) throw Error('Scoped consent fixture requires the disposable HTTPS origin');
  const origin = 'https://app-e2e.test:3443';
  const app = origin + '/app';
  const group = origin + '/scoped-consent-group';
  const need = origin + '/scoped-consent-need';
  const original = JSON.parse(originalAppDocument);
  if (original['@id'] !== app || original['interop:hasAccessNeedGroup'] !== origin + '/access-need') {
    throw Error('Original group-only fixture changed');
  }
  original['interop:hasAccessNeedGroup'] = [origin + '/access-need', group];
  const documents = new Map([
    [
      '/scoped-consent-group',
      JSON.stringify({
        '@id': group,
        '@type': [I + 'AccessNeedGroup'],
        [I + 'accessNecessity']: [ref(I + 'AccessOptional')],
        [I + 'hasAccessNeed']: [ref(need)]
      })
    ],
    [
      '/scoped-consent-need',
      JSON.stringify({
        '@id': need,
        '@type': [I + 'AccessNeed'],
        [I + 'registeredShapeTree']: [ref(profileTree)],
        [I + 'accessMode']: [ref(ACL + 'Read')]
      })
    ]
  ]);
  return { appDocument: JSON.stringify(original), documents, group, need, profileTree };
}
module.exports = { createScopedConsentFixture, profileTree };
