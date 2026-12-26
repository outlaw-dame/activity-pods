// ATProto collection names are NSIDs. Keep their original case for permission
// comparisons and repository paths.
const TOP_LEVEL = /^[A-Za-z](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/u;
const DOMAIN_SEGMENT = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/u;
const NAME = /^[A-Za-z][A-Za-z0-9]{0,62}$/u;

export function isRecordCollectionNsid(value) {
  if (typeof value !== 'string' || value.length > 317) return false;
  const segments = value.split('.');
  if (segments.length < 3) return false;

  const name = segments.pop();
  const topLevel = segments.shift();
  return TOP_LEVEL.test(topLevel) && segments.every(segment => DOMAIN_SEGMENT.test(segment)) && NAME.test(name);
}
