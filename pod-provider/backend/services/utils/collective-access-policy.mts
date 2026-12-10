/**
 * Live, fail-closed SAI consent check for a provider-authoritative Group action.
 * This is a second enforcement gate, NOT a grant issuer or client authenticator.
 * A caller must ALSO supply a verified, operation-bound grant from a trusted
 * issuer, and no app name or ctx.meta value is trusted here.
 */
import moleculer from 'moleculer';
import { hasGroupRight } from './collective-special-rights.mts';

const { MoleculerError } = moleculer.Errors;

export const RIGHTS: Readonly<Record<string, string>> = Object.freeze({
  reserve: 'apods:CreateGroup',
  read: 'apods:ReadGroups',
  members: 'apods:ManageMembers'
});

/** The Moleculer Context part the check uses. */
export interface ConsentContext {
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}
export interface LiveConsentInput {
  principal: unknown;
  app: unknown;
  operation: string;
  approvedApps: unknown;
}
interface AccountRecord {
  webId?: unknown;
  disabled?: unknown;
  deletedAt?: unknown;
  suspendedAt?: unknown;
  deleted?: unknown;
  status?: unknown;
}

function deny(code: string): never {
  throw new MoleculerError(code, 403, code);
}

function acceptedRights(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter(v => typeof v === 'string');
}

/**
 * Approved apps are explicit provider policy (not approval merely because an
 * app exists). The operator may configure multiple independent applications.
 */
export function parseApprovedApps(value: unknown): string[] {
  if (!value) return [];
  const entries = String(value).split(',').map(v => v.trim()).filter(Boolean);
  if (entries.some(v => {
    try {
      const url = new URL(v);
      return url.protocol !== 'https:' || url.href !== v || url.username ||
        url.password || url.search || url.hash;
    } catch {
      return true;
    }
  })) {
    throw new Error('PROVIDER_COLLECTIVES_APPROVED_APPS contains an invalid application URI');
  }
  return [...new Set(entries)];
}

export async function assertLiveCollectiveConsent(ctx: ConsentContext,
  { principal, app, operation, approvedApps }: LiveConsentInput): Promise<true> {
  if (!Object.hasOwn(RIGHTS, operation)) deny('COLLECTIVE_INVALID_CONSENT_OPERATION');
  if (!Array.isArray(approvedApps) || !approvedApps.includes(app)) {
    deny('COLLECTIVE_APP_NOT_APPROVED');
  }

  // Do not downgrade missing services, unavailable authoritative storage, or
  // authorization failures into "allowed" or cached grants.
  const account = await ctx.call('auth.account.findByWebId', { webId: principal }) as AccountRecord | null | undefined;
  if (!account || account.webId !== principal || account.disabled === true ||
      account.deletedAt != null || account.suspendedAt != null ||
      account.deleted === true || account.status === 'suspended' ||
      account.status === 'deleted') deny('COLLECTIVE_USER_NOT_FOUND');
  const registered = await ctx.call('app-registrations.isRegistered', {
    appUri: app, podOwner: principal
  });
  if (registered !== true) deny('COLLECTIVE_APP_NOT_REGISTERED');

  const rights = acceptedRights(await ctx.call('access-authorizations.getSpecialRights', {
    appUri: app, podOwner: principal
  }));
  if (!hasGroupRight(rights, RIGHTS[operation]!.slice('apods:'.length))) {
    deny('COLLECTIVE_APP_CONSENT_MISSING');
  }
  return true;
}
