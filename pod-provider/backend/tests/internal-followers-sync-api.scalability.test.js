const fs = require('fs');
const path = require('path');

const source = fs.readFileSync(
  path.join(__dirname, '../services/internal-followers-sync-api.service.mts'),
  'utf8'
);

describe('internal-followers-sync-api SPARQL scalability', () => {
  test('reverse follow lookup uses the follow index, not a query across every Pod', () => {
    const section = source.slice(
      source.indexOf('getLocalFollowersOfRemote:'),
      source.indexOf('// =========================================================================\n    // POST /unfollow')
    );

    // Each Pod has its own dataset, so a query with no dataset is refused and one per Pod scales
    // with the number of accounts. The index answers with one lookup in the settings dataset.
    expect(section).toContain("'local-follow-index.followersOf'");
    expect(section).not.toContain('?actorUri as:following ?followingUri');
  });

  test('candidate actor lookups remain explicitly bounded', () => {
    expect(source).toContain('const MAX_CONCURRENT_LOOKUPS = 10;');
    expect(source).toContain('i += MAX_CONCURRENT_LOOKUPS');
    expect(source).toContain('actorUris.slice(i, i + MAX_CONCURRENT_LOOKUPS)');
  });
});
