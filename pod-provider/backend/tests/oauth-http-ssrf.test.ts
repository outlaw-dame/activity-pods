interface LookupRow {
  address: string;
  family: number;
}
type LookupCallback = (error: Error | null, rows?: LookupRow[]) => void;
/** The two lookups of the dns module that the code under test calls, in the shape these tests answer them. */
interface DnsLookups {
  lookup: (hostname: string, options: unknown, callback: LookupCallback) => void;
  promises: { lookup: (hostname: string) => Promise<LookupRow[]> };
}

const dns: DnsLookups = require('dns');
const {
  isPrivateIp,
  isIpLiteralHost,
  canonicalIp,
  assertSafeTarget,
  guardedLookup,
  guardedAgent
} = require('../utils/oauth-http.mts');

const mockResolve = (answers: Record<string, LookupRow[]>) => {
  jest.spyOn(dns, 'lookup').mockImplementation((hostname, options, callback) => {
    const rows = answers[hostname];
    if (!rows) return callback(Object.assign(new Error(`getaddrinfo ENOTFOUND ${hostname}`), { code: 'ENOTFOUND' }));
    return callback(null, rows);
  });
  jest.spyOn(dns.promises, 'lookup').mockImplementation(async hostname => {
    const rows = answers[hostname];
    if (!rows) throw Object.assign(new Error(`getaddrinfo ENOTFOUND ${hostname}`), { code: 'ENOTFOUND' });
    return rows;
  });
};

interface LookupResult {
  error: (Error & { code?: string }) | null;
  address: string | LookupRow[] | undefined;
  family: number | undefined;
}

const lookup = (hostname: string, options: Record<string, unknown>) =>
  new Promise<LookupResult>(resolve => {
    guardedLookup(
      hostname,
      options,
      (error: LookupResult['error'], address: LookupResult['address'], family: LookupResult['family']) =>
        resolve({ error, address, family })
    );
  });

afterEach(() => jest.restoreAllMocks());

describe('isPrivateIp', () => {
  test.each([
    // IPv4 non-public ranges
    '0.0.0.0',
    '0.255.1.1',
    '10.0.0.1',
    '100.64.0.1',
    '100.127.255.254',
    '127.0.0.1',
    '127.255.255.254',
    '169.254.169.254',
    '172.16.0.1',
    '172.31.255.255',
    '192.0.0.8',
    '192.0.2.1',
    '192.88.99.1',
    '192.168.1.1',
    '198.18.0.1',
    '198.19.255.255',
    '198.51.100.7',
    '203.0.113.9',
    '224.0.0.1',
    '239.255.255.250',
    '240.0.0.1',
    '255.255.255.255',
    // IPv6 non-public ranges
    '::',
    '::1',
    '::a00:1',
    '::ffff:127.0.0.1',
    '::ffff:7f00:1',
    '0:0:0:0:0:ffff:a9fe:a9fe',
    '::FFFF:192.168.0.1',
    '64:ff9b::a00:1',
    '100::1',
    '2001::1',
    '2001:db8::1',
    '2002:a00:1::1',
    'fc00::1',
    'fd12:3456::1',
    'fe80::1',
    'fe80::1%eth0',
    'fec0::1',
    'ff02::1',
    // not an address at all
    'example.org',
    ''
  ])('refuses %s', ip => {
    expect(isPrivateIp(ip)).toBe(true);
  });

  test.each([
    '1.1.1.1',
    '8.8.8.8',
    '100.63.255.255',
    '100.128.0.0',
    '172.15.255.255',
    '172.32.0.0',
    '198.17.255.255',
    '198.20.0.0',
    '223.255.255.255',
    '::ffff:8.8.8.8',
    '2606:4700:4700::1111',
    '2a00:1450:4001::200e'
  ])('allows the public address %s', ip => {
    expect(isPrivateIp(ip)).toBe(false);
  });

  test('unmaps IPv4-mapped IPv6 addresses', () => {
    expect(canonicalIp('::ffff:10.1.2.3')).toEqual({ address: '10.1.2.3', family: 4 });
    expect(canonicalIp('::ffff:0a01:0203')).toEqual({ address: '10.1.2.3', family: 4 });
    expect(canonicalIp('[2001:DB8::1]')).toEqual({ address: '2001:db8::1', family: 6 });
  });

  test('recognises IP-literal hosts', () => {
    expect(isIpLiteralHost('10.0.0.1')).toBe(true);
    expect(isIpLiteralHost('[::1]')).toBe(true);
    expect(isIpLiteralHost('example.org')).toBe(false);
  });
});

describe('assertSafeTarget', () => {
  test('accepts a name that resolves only to public addresses', async () => {
    mockResolve({ 'social.example': [{ address: '93.184.216.34', family: 4 }] });
    await expect(assertSafeTarget('https://social.example/users/a', false)).resolves.toHaveLength(1);
  });

  test('refuses a name when any of its addresses is private', async () => {
    mockResolve({
      'mixed.example': [
        { address: '93.184.216.34', family: 4 },
        { address: '::ffff:127.0.0.1', family: 6 }
      ]
    });
    await expect(assertSafeTarget('https://mixed.example/', false)).rejects.toMatchObject({
      code: 'UNSAFE_TARGET',
      reason: 'private_address'
    });
  });

  test('refuses IP literals when asked, and private literals always', async () => {
    await expect(assertSafeTarget('https://93.184.216.34/', false, { rejectIpLiteral: true })).rejects.toMatchObject({
      reason: 'ip_literal'
    });
    await expect(assertSafeTarget('https://[::1]/', false, { rejectIpLiteral: true })).rejects.toMatchObject({
      reason: 'ip_literal'
    });
    await expect(assertSafeTarget('https://100.64.0.1/', false)).rejects.toMatchObject({ reason: 'private_address' });
    await expect(assertSafeTarget('https://[fd00::1]/', false)).rejects.toMatchObject({ reason: 'private_address' });
    await expect(assertSafeTarget('https://93.184.216.34/', false)).resolves.toHaveLength(1);
  });

  test('keeps the localhost development exception for OAuth client metadata', async () => {
    mockResolve({ localhost: [{ address: '127.0.0.1', family: 4 }] });
    await expect(assertSafeTarget('http://localhost:3000/client.json', true)).resolves.toHaveLength(1);
    await expect(assertSafeTarget('http://localhost:3000/client.json', false)).rejects.toThrow(/https/);
  });

  test('refuses http and credentials', async () => {
    await expect(assertSafeTarget('http://social.example/', false)).rejects.toThrow(/https/);
    await expect(assertSafeTarget('https://user:pw@social.example/', false)).rejects.toMatchObject({
      reason: 'credentials'
    });
  });
});

describe('guardedLookup (connection-time check against DNS rebinding)', () => {
  test('answers with the validated addresses in the requested shape', async () => {
    mockResolve({
      'social.example': [
        { address: '93.184.216.34', family: 4 },
        { address: '2606:2800:220:1::248', family: 6 }
      ]
    });
    await expect(lookup('social.example', {})).resolves.toEqual({
      error: null,
      address: '93.184.216.34',
      family: 4
    });
    await expect(lookup('social.example', { family: 6 })).resolves.toMatchObject({ address: '2606:2800:220:1::248' });
    const all = await lookup('social.example', { all: true });
    expect(all.address).toHaveLength(2);
  });

  test('fails the connection when the name now resolves to a private address', async () => {
    mockResolve({ 'rebind.example': [{ address: '169.254.169.254', family: 4 }] });
    const { error } = await lookup('rebind.example', {});
    expect(error).toMatchObject({ code: 'UNSAFE_TARGET', reason: 'private_address' });
  });

  test('fails when any one of several addresses is private', async () => {
    mockResolve({
      'rebind.example': [
        { address: '93.184.216.34', family: 4 },
        { address: '10.0.0.5', family: 4 }
      ]
    });
    const { error } = await lookup('rebind.example', { all: true });
    expect(error).toMatchObject({ code: 'UNSAFE_TARGET' });
  });

  test('passes DNS errors through', async () => {
    mockResolve({});
    const { error } = await lookup('missing.example', {});
    expect(error).toMatchObject({ code: 'ENOTFOUND' });
  });
});

describe('guardedAgent', () => {
  test('gives https requests to a DNS name the guarded agent', () => {
    const agent = guardedAgent(new URL('https://social.example/users/a'));
    expect(agent.options.lookup).toBe(guardedLookup);
  });

  test('refuses plain http and private IP literals (which bypass the lookup), including on redirects', () => {
    expect(() => guardedAgent(new URL('http://social.example/'))).toThrow(
      expect.objectContaining({ reason: 'not_https' })
    );
    expect(() => guardedAgent(new URL('https://127.0.0.1/'))).toThrow(
      expect.objectContaining({ reason: 'private_address' })
    );
    expect(() => guardedAgent(new URL('https://[::ffff:10.0.0.1]/'))).toThrow(
      expect.objectContaining({ reason: 'private_address' })
    );
    expect(guardedAgent(new URL('https://93.184.216.34/'))).toBeTruthy();
  });
});
