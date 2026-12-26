interface ShapeTreeName {
  /** The shape tree's label in each language. */
  label?: Record<string, string>;
  types?: string[];
}

/** An access need in plain words, such as "Read/Write Messages": the rights asked, then the kind of data. */
export const accessNeedName = (accessRights: string[], shapeTree: ShapeTreeName, locale: string): string =>
  [accessRights.join('/'), shapeTree.label?.[locale] || shapeTree.types?.join(', ')].filter(Boolean).join(' ');
