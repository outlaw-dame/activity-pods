import { describe, test, expect } from '@jest/globals';
import { collectExport } from './export';
import type { ExportPage } from './export';

describe('collectExport', () => {
  test('puts the pages together into the file Mastodon reads', async () => {
    const asked: (string | null)[] = [];
    const pages: Record<string, ExportPage> = {
      start: {
        rows: ['ana@one.example', 'bo@two.example'],
        unnamed: ['https://gone.example/u/c'],
        next: 'https://x/1'
      },
      'https://x/1': { rows: ['bo@two.example', 'di@three.example'], unnamed: [], next: null }
    };
    const file = await collectExport('following', async (_type, after) => {
      asked.push(after);
      return pages[after ?? 'start'];
    });
    expect(asked).toEqual([null, 'https://x/1']);
    expect(file).toEqual({
      name: 'following_accounts.csv',
      csv: 'Account address,Show boosts,Notify on new posts,Languages\nana@one.example,true,false,\nbo@two.example,true,false,\ndi@three.example,true,false,\n',
      count: 3,
      unnamed: ['https://gone.example/u/c']
    });
  });

  test('blocked accounts and domains have no header', async () => {
    const page = async () => ({ rows: ['bad.example'], unnamed: [], next: null });
    expect((await collectExport('domain_blocks', page)).csv).toBe('bad.example\n');
  });
});
