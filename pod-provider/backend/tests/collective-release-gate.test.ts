'use strict';

const gate = require('../services/utils/collective-release-gate.mts');
const { CollectiveReservationsService: reservations } = require('../services/collective-reservations.service.mts');
const { CollectiveReservationsApiService: api } = require('../services/collective-reservations-api.service.mts');
const {
  CollectiveProvisioningLeasesService: leases
} = require('../services/collective-provisioning-leases.service.mts');

describe('incomplete SAI bridge cannot be enabled with environment variables', () => {
  test('a code-reviewed release fuse stays closed', () => {
    expect(gate).toEqual({ CONSENT_BRIDGE_RELEASED: false });
    // An ES module's exports are read-only bindings: the fuse cannot be flipped at runtime.
    expect(() => {
      gate.CONSENT_BRIDGE_RELEASED = true;
    }).toThrow(TypeError);
    expect(gate.CONSENT_BRIDGE_RELEASED).toBe(false);
    expect(reservations.settings.enabled).toBe(false);
    expect(api.settings.enabled).toBe(false);
    expect(leases.settings.enabled).toBe(false);
  });

  test('provider startup never registers an unauthorized Group route', async () => {
    const calls: unknown[][] = [];
    await api.started.call({
      settings: api.settings,
      broker: { call: async (...args: unknown[]) => calls.push(args) }
    });
    expect(calls).toEqual([]);
  });
});
