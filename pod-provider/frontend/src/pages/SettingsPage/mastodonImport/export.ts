/** The files Mastodon's import page reads, put together from the pages of /api/mastodon-export. */
export type ExportType = 'following' | 'blocks' | 'mutes' | 'domain_blocks';

export interface ExportPage {
  rows: string[];
  unnamed: string[];
  next: string | null;
}

/** As Mastodon's own export writes them: two of the files have a header, and say how each account is followed or muted. */
const FILES: Record<ExportType, { name: string; header?: string; row: (value: string) => string }> = {
  following: {
    name: 'following_accounts.csv',
    header: 'Account address,Show boosts,Notify on new posts,Languages',
    row: value => `${value},true,false,`
  },
  blocks: { name: 'blocked_accounts.csv', row: value => value },
  mutes: { name: 'muted_accounts.csv', header: 'Account address,Hide notifications', row: value => `${value},true` },
  domain_blocks: { name: 'blocked_domains.csv', row: value => value }
};

export const EXPORT_TYPES = Object.keys(FILES) as ExportType[];

export const collectExport = async (
  type: ExportType,
  readPage: (type: ExportType, after: string | null) => Promise<ExportPage>,
  onProgress?: (accounts: number) => void
) => {
  const rows = new Set<string>();
  const unnamed: string[] = [];
  let after: string | null = null;
  do {
    // Each page starts where the one before ended.
    // eslint-disable-next-line no-await-in-loop
    const page: ExportPage = await readPage(type, after);
    page.rows.forEach(row => rows.add(row));
    unnamed.push(...page.unnamed);
    if (page.next === after) break;
    after = page.next;
    onProgress?.(rows.size + unnamed.length);
  } while (after);
  const { name, header, row } = FILES[type];
  const lines = [...(header ? [header] : []), ...Array.from(rows, row)];
  return { name, csv: `${lines.join('\n')}\n`, count: rows.size, unnamed };
};
