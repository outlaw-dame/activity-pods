import { describe, expect, it } from '@jest/globals';
import { federationSummary, healthSummary } from './providerStatus';
import type { ProviderStatus } from './providerStatus';

const status = (changes: Partial<ProviderStatus['federation']> = {}, parts = {}): ProviderStatus => ({
  storage: true,
  cache: true,
  ...parts,
  federation: { state: 'ready', activitypub: 'running', atproto: 'running', deliveriesInProgress: 2, ...changes }
});

describe('healthSummary', () => {
  it('is healthy only when every part works', () => {
    expect(healthSummary(status())).toMatchObject({ headline: 'app.dashboard.health.ok', tone: 'good' });
    expect(healthSummary(status({}, { cache: false }))).toMatchObject({ tone: 'bad' });
    expect(healthSummary(status({ state: 'down' }))).toMatchObject({ tone: 'bad' });
  });

  it('names the part that does not answer', () => {
    const { rows } = healthSummary(status({}, { storage: false }));
    expect(rows.filter(row => row.tone === 'bad').map(row => row.label)).toEqual(['app.dashboard.part.storage']);
  });

  it('is starting, not broken, while the federation server starts', () => {
    expect(healthSummary(status({ state: 'starting' }))).toMatchObject({
      headline: 'app.dashboard.health.starting',
      tone: 'neutral'
    });
  });
});

describe('federationSummary', () => {
  it('counts both networks alike', () => {
    expect(federationSummary(status())).toMatchObject({ headline: 'app.dashboard.federation_state.on', tone: 'good' });
    const partial = { headline: 'app.dashboard.federation_state.partial', tone: 'bad' };
    expect(federationSummary(status({ activitypub: 'stopped' }))).toMatchObject(partial);
    expect(federationSummary(status({ atproto: 'stopped' }))).toMatchObject(partial);
  });

  it('does not call a network that was turned off a fault', () => {
    expect(federationSummary(status({ atproto: 'off' }))).toMatchObject({ tone: 'good' });
  });

  it('says when nothing runs, and shows the deliveries only when they are known', () => {
    const down = status({ state: 'down', activitypub: 'stopped', atproto: 'stopped', deliveriesInProgress: null });
    expect(federationSummary(down)).toMatchObject({ headline: 'app.dashboard.federation_state.off', tone: 'bad' });
    expect(federationSummary(down).rows).toHaveLength(2);
    expect(federationSummary(status({ deliveriesInProgress: 0 })).rows[2]).toMatchObject({ value: 0 });
  });
});
