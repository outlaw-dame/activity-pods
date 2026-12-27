// The frontend's runtime configuration (/.well-known/config.js): values are escaped as JSON, unset settings are
// null instead of the string "undefined", and the theme colours always parse, so the app never renders blank.
jest.mock('../config/config.js', () => ({}));
const {
  frontendConfigScript,
  DEFAULT_COLOR_PRIMARY,
  DEFAULT_COLOR_SECONDARY
} = require('../services/frontend-config.mts');

const base = {
  INSTANCE_NAME: 'Pods',
  INSTANCE_DESCRIPTION: { en: 'A provider', fr: undefined },
  INSTANCE_OWNER: undefined,
  INSTANCE_AREA: '',
  AVAILABLE_LOCALES: ['en'],
  DEFAULT_LOCALE: 'en',
  ENABLE_GROUPS: false,
  BASE_URL: 'https://pods.example/',
  MAPBOX_ACCESS_TOKEN: undefined,
  COLOR_PRIMARY: '#123abc',
  COLOR_SECONDARY: '#fff'
};

/** The global the script writes to: CONFIG is the configuration it sets, as the app reads it. */
interface ScriptWindow {
  CONFIG?: any;
  pwned?: unknown;
}

function run(config: Record<string, unknown>) {
  const window: ScriptWindow = {};
  // eslint-disable-next-line no-new-func
  new Function('window', frontendConfigScript(config))(window);
  return window.CONFIG;
}

test('configured values pass through and the backend URL is named', () => {
  const config = run(base);
  expect(config.BACKEND_URL).toBe('https://pods.example/');
  expect(config.COLOR_PRIMARY).toBe('#123abc');
  expect(config.COLOR_SECONDARY).toBe('#fff');
  expect(config.AVAILABLE_LOCALES).toEqual(['en']);
  expect(config.ENABLE_GROUPS).toBe(false);
  expect(frontendConfigScript(base)).toContain('https://pods.example/');
});

test('unset settings are null, never the string "undefined"', () => {
  const config = run(base);
  expect(config.INSTANCE_OWNER).toBeNull();
  expect(config.INSTANCE_AREA).toBeNull();
  expect(config.MAPBOX_ACCESS_TOKEN).toBeNull();
  expect(config.INSTANCE_DESCRIPTION).toEqual({ en: 'A provider', fr: null });
  expect(frontendConfigScript(base)).not.toContain('"undefined"');
});

test('unset or invalid colours fall back to the defaults', () => {
  for (const [primary, secondary] of [
    [undefined, undefined],
    ['', ' '],
    ['undefined', 'red;} body{'],
    ['#12', 'blue']
  ]) {
    const config = run({ ...base, COLOR_PRIMARY: primary, COLOR_SECONDARY: secondary });
    expect(config.COLOR_PRIMARY).toBe(DEFAULT_COLOR_PRIMARY);
    expect(config.COLOR_SECONDARY).toBe(DEFAULT_COLOR_SECONDARY);
  }
});

test('quotes, backslashes and script tags in values cannot break or extend the script', () => {
  const name = 'A "quoted" \\ name"; window.pwned = true; "</script>';
  const window: ScriptWindow = {};
  // eslint-disable-next-line no-new-func
  new Function('window', frontendConfigScript({ ...base, INSTANCE_NAME: name }))(window);
  expect(window.CONFIG.INSTANCE_NAME).toBe(name);
  expect(window.pwned).toBeUndefined();
});

test('names the address the app lives at, or null', () => {
  expect(run({ ...base, FRONTEND_URL: 'https://pods.example/' }).APP_URL).toBe('https://pods.example/');
  expect(run(base).APP_URL).toBeNull();
});

test('lists the provider apps, leaving out blanks, repeats and addresses that are not safe to open', () => {
  expect(run(base).PROVIDER_APPS).toEqual([]);
  const PROVIDER_APPS =
    ' https://app.example/activitypods/app, ,https://app.example/activitypods/app,http://localhost:8794/app,' +
    'http://app.example/app,javascript:alert(1),https://user:pass@app.example/app,nonsense';
  expect(run({ ...base, PROVIDER_APPS }).PROVIDER_APPS).toEqual([
    'https://app.example/activitypods/app',
    'http://localhost:8794/app'
  ]);
});
