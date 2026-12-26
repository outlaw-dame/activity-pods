/**
 * The backend's internal calls to the sidecar (block enforcement, MRF admin) build their base URL from settings.
 * Before: SIDECAR_WEBHOOK_URL holding the delivery handoff endpoint (.../webhook/outbox) became the base, and every
 * call went to .../webhook/outbox/api/internal/... and got a 404. After: only that setting's origin is used.
 */
const { sidecarBaseUrl, DEFAULT_SIDECAR_BASE_URL } = require('../utils/sidecar-base-url.mts');

describe('sidecarBaseUrl', () => {
  test('uses only the origin of a legacy SIDECAR_WEBHOOK_URL that names an endpoint', () => {
    const env = { SIDECAR_WEBHOOK_URL: 'http://fedify-sidecar.railway.internal:8080/webhook/outbox' };
    expect(sidecarBaseUrl(env, ['ATPROTO_BLOCKS_SIDECAR_URL', 'MRF_ADMIN_BASE_URL'])).toBe(
      'http://fedify-sidecar.railway.internal:8080'
    );
  });

  test('an explicit base wins and keeps its path prefix, without a trailing slash', () => {
    const env = {
      MRF_ADMIN_BASE_URL: 'https://sidecar.example/prefix/',
      SIDECAR_WEBHOOK_URL: 'http://other:8080/webhook/outbox'
    };
    expect(sidecarBaseUrl(env, ['ATPROTO_BLOCKS_SIDECAR_URL', 'MRF_ADMIN_BASE_URL'])).toBe(
      'https://sidecar.example/prefix'
    );
  });

  test('explicit names are tried in order and blank values are skipped', () => {
    const env = { ATPROTO_BLOCKS_SIDECAR_URL: '  ', MRF_ADMIN_BASE_URL: 'http://mrf:8080' };
    expect(sidecarBaseUrl(env, ['ATPROTO_BLOCKS_SIDECAR_URL', 'MRF_ADMIN_BASE_URL'])).toBe('http://mrf:8080');
    expect(sidecarBaseUrl({ ATPROTO_BLOCKS_SIDECAR_URL: 'http://blocks:1', MRF_ADMIN_BASE_URL: 'http://mrf:2' }, [
      'ATPROTO_BLOCKS_SIDECAR_URL',
      'MRF_ADMIN_BASE_URL'
    ])).toBe('http://blocks:1');
  });

  test('falls back to the default when nothing usable is set', () => {
    expect(sidecarBaseUrl({}, ['MRF_ADMIN_BASE_URL'])).toBe(DEFAULT_SIDECAR_BASE_URL);
    expect(sidecarBaseUrl({ SIDECAR_WEBHOOK_URL: 'not a url' }, ['MRF_ADMIN_BASE_URL'])).toBe(DEFAULT_SIDECAR_BASE_URL);
  });
});
