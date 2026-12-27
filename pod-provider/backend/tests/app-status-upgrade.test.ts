// An app that asks for a new right changes its access needs and its dc:modified. Every account that approved the
// earlier version must then see upgradeNeeded from /.well-known/app-status, which apps (Paper, and the ActivityPods
// app framework's BackgroundChecks) use to send the owner to the Pod's approval page. An app missing a right gets a
// 403 naming it (middlewares/app-control.mts) and relies on this to ask, instead of failing silently.
jest.mock('../config/config', () => ({ BASE_URL: 'https://pod.example/' }));
const { AppStatusService } = require('../services/app-status.mts');

const OWNER = 'https://pod.example/alice';
const APP = 'https://memory.example/app';
const BEFORE = '2026-12-19T12:30:00Z';
// When the app's access needs gained apods:Follow and apods:Interact.
const NOW = '2026-12-27T04:55:00.000Z';

function status({ installed, stored, current }: { installed: boolean; stored?: string; current?: string }) {
  const calls: string[] = [];
  const ctx = {
    // As an app calls it, with its own token: the app is the caller and the owner is impersonated.
    params: {},
    meta: { webId: APP, impersonatedUser: OWNER } as Record<string, unknown>,
    call: async (action: string) => {
      calls.push(action);
      switch (action) {
        case 'app-registrations.isRegistered':
          return installed;
        case 'ldp.remote.getStored':
          return { id: APP, 'dc:modified': stored };
        case 'ldp.remote.getNetwork':
          return { id: APP, 'dc:modified': current };
        case 'solid-notifications.provider.webhook.getAppChannels':
          return [];
        default:
          throw new Error(`Unexpected call ${action}`);
      }
    }
  };
  return { calls, result: AppStatusService.actions.get(ctx) };
}

test('an account that approved the earlier version is asked to approve the new rights', async () => {
  const { result } = status({ installed: true, stored: BEFORE, current: NOW });
  await expect(result).resolves.toMatchObject({ installed: true, upgradeNeeded: true, onlineBackend: true });
});

test('once the owner has approved the new version, nothing more is asked', async () => {
  const { result } = status({ installed: true, stored: '2026-12-27T04:55:00Z', current: NOW });
  await expect(result).resolves.toMatchObject({ installed: true, upgradeNeeded: false });
});

test('an app not installed is registered, not upgraded', async () => {
  const { result, calls } = status({ installed: false, current: NOW });
  await expect(result).resolves.toMatchObject({ installed: false, upgradeNeeded: undefined });
  expect(calls).not.toContain('ldp.remote.getStored');
});
