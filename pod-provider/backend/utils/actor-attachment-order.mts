/**
 * Keeps the links and facts of a profile in the order the person put them.
 *
 * A Pod stores a profile as triples, and those of one property have no order, so links came back in any order after
 * they were saved. Each one therefore gets a number when the profile is written. Reads are sorted by it and don't
 * show it. What was saved before has no numbers and stays as the store gives it, until the next time it is saved.
 *
 * The files of a post are kept in order the same way (utils/post-attachment-order.mts).
 */
type JsonRecord = Record<string, unknown>;

const POSITION = 'http://schema.org/position';
// The ways a context can shorten it.
const POSITION_KEYS = [POSITION, 'schema:position', 'https://schema.org/position'];

const isRecord = (value: unknown): value is JsonRecord => !!value && typeof value === 'object' && !Array.isArray(value);
const positionKey = (item: JsonRecord): string | undefined => POSITION_KEYS.find(key => key in item);
/** An entry stored inside the profile. One with an id of its own is another resource, which isn't written to. */
const isOwnEntry = (item: unknown): item is JsonRecord =>
  isRecord(item) &&
  typeof (item.id ?? item['@id'] ?? '_:') === 'string' &&
  String(item.id ?? item['@id'] ?? '_:').startsWith('_:');

const without = (item: JsonRecord): JsonRecord =>
  Object.fromEntries(Object.entries(item).filter(([key]) => !POSITION_KEYS.includes(key)));

function positionOf(item: unknown): number {
  const key = isRecord(item) ? positionKey(item) : undefined;
  const value = key ? (item as JsonRecord)[key] : undefined;
  const number = Number(isRecord(value) ? value['@value'] : value);
  return value != null && Number.isFinite(number) ? number : Number.POSITIVE_INFINITY;
}

/** The profile with a number on each entry, for the store. */
export function numberAttachments<T>(actor: T): T {
  if (!isRecord(actor) || !Array.isArray(actor.attachment) || actor.attachment.length < 2) return actor;
  return {
    ...actor,
    attachment: actor.attachment.map((item, index) =>
      isOwnEntry(item) ? { ...without(item), [POSITION]: index } : item
    )
  };
}

/**
 * The profile with its entries in order and without their numbers; the same object when there are none.
 * With `keepNumbers`, for a read that is compared with the store or saved again, the numbers stay.
 */
export function orderAttachments<T>(actor: T, { keepNumbers = false }: { keepNumbers?: boolean } = {}): T {
  if (!isRecord(actor)) return actor;
  const { attachment } = actor;
  const items = Array.isArray(attachment) ? attachment : [attachment];
  if (!items.some(item => isRecord(item) && positionKey(item))) return actor;
  const ordered = items
    .map((item, index) => ({ item, index, position: positionOf(item) }))
    .sort((a, b) => (a.position === b.position ? a.index - b.index : a.position - b.position))
    .map(({ item }) => (isRecord(item) && !keepNumbers ? without(item) : item));
  return { ...actor, attachment: Array.isArray(attachment) ? ordered : ordered[0] };
}
