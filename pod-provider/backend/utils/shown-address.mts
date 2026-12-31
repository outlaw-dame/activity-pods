/**
 * The address to show for an account of this server: what its actor states (FEP-2c59, written by
 * services/fediverse-address.service.mts), or `username@server`.
 *
 * Apps can write to a profile, so a stated address counts only with the account's own username in it.
 */
export function shownAddress(username: string, host: string, stated: unknown): string {
  const [address] = [stated].flat().filter((value): value is string => typeof value === 'string');
  const [name, domain, ...rest] = (address ?? '').split('@');
  return domain && !rest.length && name === username && /^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(domain)
    ? `${username}@${domain}`
    : `${username}@${host}`;
}
