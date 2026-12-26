import { arrayOf } from '@semapps/ldp';

type JsonRecord = Record<string, unknown>;
type Loose = JsonRecord | null | undefined;

const matchTemplateObj = (obj: unknown, template: unknown): boolean => {
  if (typeof template !== 'object' && !Array.isArray(template)) {
    return obj === template;
  }

  const templateKeys = Object.keys(template as JsonRecord);

  // Iterate through template object.
  for (const templateKey of templateKeys) {
    // Recurse, if the template property is an object or array.
    if (
      typeof (template as JsonRecord)[templateKey] === 'object' ||
      Array.isArray((template as JsonRecord)[templateKey])
    ) {
      if (!matchTemplateObj((obj as Loose)?.[templateKey], (template as JsonRecord)[templateKey])) return false;
    } else if ((template as JsonRecord)[templateKey] !== (obj as Loose)?.[templateKey]) {
      // If template property does not match object's property, return false;
      return false;
    }
  }

  return true;
};

/**
 * Validate that
 * - The activity has a capability with an ActivityGrant that matches the templateActivity.
 * - The activity matches the ActivityGrant.
 *
 * Matching means that the object needs to have all fields the template has as well, i.e. is a superset.
 */
export const hasActivityGrant = (
  capabilityPresentation: unknown,
  templateActivity: unknown,
  activity?: unknown
): boolean => {
  if (!activity || typeof activity !== 'object') return false;
  const vcs = arrayOf((capabilityPresentation as JsonRecord | null | undefined)?.verifiableCredential);
  if (vcs.length === 0) return false;

  const lastCredentialSubject = vcs[vcs.length - 1].credentialSubject as JsonRecord | null | undefined;
  if (!lastCredentialSubject || !lastCredentialSubject.hasActivityGrant) return false;

  // Check if one of the grants matches template activity and the provided activity.
  const grants = arrayOf(lastCredentialSubject.hasActivityGrant);
  return grants.some((grant: JsonRecord) => {
    if (!arrayOf(grant.type).includes('ActivityGrant')) return false;

    // Check if all fields in the templateActivity are included in the grant too.
    const grantMatchesTemplate = matchTemplateObj(grant.activity, templateActivity);
    if (!grantMatchesTemplate) return false;

    // Check if all fields in the grant are included in the activity too.
    const activityMatchesGrant = matchTemplateObj(activity, grant.activity);
    return activityMatchesGrant;
  });
};
