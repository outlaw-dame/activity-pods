/**
 * Addresses that can never receive mail: the special-use names of RFC 2606 and RFC 6761 (.invalid, .test,
 * .example, .localhost and example.com/.net/.org) and .local (mDNS, RFC 6762). Test accounts sign up with
 * them; sending to one wastes the provider's mail quota and counts as a bounce against the sending domain.
 */
const RESERVED_TLDS = new Set(['invalid', 'test', 'example', 'localhost', 'local']);
const RESERVED_DOMAINS = new Set(['example.com', 'example.net', 'example.org']);

export function isUndeliverableEmail(address: unknown): boolean {
  if (typeof address !== 'string') return true;
  const at = address.lastIndexOf('@');
  if (at < 1) return true;
  const domain = address.slice(at + 1).trim().toLowerCase().replace(/\.+$/u, '');
  if (!domain) return true;
  const labels = domain.split('.');
  if (RESERVED_TLDS.has(labels[labels.length - 1] ?? '')) return true;
  return RESERVED_DOMAINS.has(labels.slice(-2).join('.'));
}
