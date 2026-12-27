// A new account is opted out of Bridgy Fed on both networks by default: one Settings block of each bot.
jest.mock('@semapps/ldp', () => ({
  getDatasetFromUri: (uri: string) => new URL(uri).pathname.split('/')[1],
  getWebIdFromUri: (uri: string) => {
    const url = new URL(uri);
    return `${url.origin}/${url.pathname.split('/')[1]}`;
  }
}));

jest.mock('../config/config', () => ({
  BASE_URL: 'https://pod.example/',
  PORT: 3000,
  FRONTEND_URL: 'https://app.example/'
}));

const fs = require('fs');
const path = require('path');
const { UserSettingsApiService: userSettings } = require('../services/dashboard/user-settings-api.service.mts');

const ALICE = 'https://pod.example/alice';
const BRIDGY_AT_BOT = 'did:plc:xbifsywyv5pka5jlknhv5yv3';
const BRIDGY_AP_BOT = '@bsky.brid.gy@bsky.brid.gy';

interface BlockEntry {
  subjectProtocol: string;
  subjectCanonicalId: string;
}

interface CreatedEntry {
  container: string;
  data: BlockEntry;
  webId: string;
}

function makeService(entries: BlockEntry[] = []) {
  const created: CreatedEntry[] = [];
  const service = {
    settings: {},
    logger: { warn: jest.fn(), info: jest.fn(), error: jest.fn() },
    listByContainer: jest.fn(async (_ctx, _webId, container) => (container === 'blocks' ? entries : []))
  };
  const ctx = (webId: string) => ({
    params: { webId },
    meta: {},
    call: jest.fn(async (action, params, opts) => {
      if (action !== 'user-settings-api.create') throw new Error(`unexpected ${action}`);
      created.push({ ...params, webId: opts.meta.webId });
      return { data: params.data };
    })
  });
  const seed = (webId: string) => userSettings.actions.seedBridgeBotBlocks.call(service, ctx(webId));
  return { service, created, seed };
}

afterEach(() => {
  delete process.env.APDM_BRIDGY_OPTOUT_DEFAULT;
});

describe('default Bridgy Fed opt-out', () => {
  test('adds a block of each bridge bot to a new account, as its own Settings entries', async () => {
    const { created, seed } = makeService();
    await expect(seed(ALICE)).resolves.toEqual({ seeded: 2 });
    expect(created).toEqual([
      {
        container: 'blocks',
        data: { subjectProtocol: 'atproto', subjectCanonicalId: BRIDGY_AT_BOT },
        webId: ALICE
      },
      {
        container: 'blocks',
        data: { subjectProtocol: 'activitypub', subjectCanonicalId: BRIDGY_AP_BOT },
        webId: ALICE
      }
    ]);
  });

  test('does not add a block the account already has, under any of its names', async () => {
    const { created, seed } = makeService([{ subjectProtocol: 'atproto', subjectCanonicalId: 'ap.brid.gy' }]);
    await expect(seed(ALICE)).resolves.toEqual({ seeded: 1 });
    expect(created.map(c => c.data.subjectCanonicalId)).toEqual([BRIDGY_AP_BOT]);

    const both = makeService([
      { subjectProtocol: 'atproto', subjectCanonicalId: BRIDGY_AT_BOT },
      { subjectProtocol: 'activitypub', subjectCanonicalId: '@BSKY.brid.gy@bsky.brid.gy' }
    ]);
    await expect(both.seed(ALICE)).resolves.toEqual({ seeded: 0 });
  });

  test('APDM_BRIDGY_OPTOUT_DEFAULT=false turns it off', async () => {
    process.env.APDM_BRIDGY_OPTOUT_DEFAULT = 'false';
    const { created, seed } = makeService();
    await expect(seed(ALICE)).resolves.toEqual({ seeded: 0, reason: 'disabled' });
    expect(created).toEqual([]);
  });

  test('is not an API route', () => {
    const source = fs.readFileSync(path.join(__dirname, '../services/dashboard/user-settings-api.service.mts'), 'utf8');
    expect(source).not.toMatch(/'[A-Z]+ [^']*':\s*'user-settings-api\.seedBridgeBotBlocks'/);
  });

  test('runs after an ordinary signup, off its path', () => {
    const source = fs.readFileSync(path.join(__dirname, '../services/utils/signup-identity-provisioning.mts'), 'utf8');
    const call = source.indexOf("'user-settings-api.seedBridgeBotBlocks'");
    expect(call).toBeGreaterThan(source.indexOf("timing.log(this.logger, username, 'ok')"));
    // Not awaited, and its failure is caught.
    const statement = source.slice(source.lastIndexOf('if (!coordinated)', call), source.indexOf(');\n', call) + 3);
    expect(statement).not.toMatch(/await/);
    expect(source.slice(call, call + 400)).toMatch(/\.catch\(/);
  });
});
