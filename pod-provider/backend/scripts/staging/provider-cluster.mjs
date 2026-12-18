/*
 * Joins a running provider's Moleculer cluster as a short-lived operator node and calls one action there.
 * Used by the hosted-staging operator scripts in this directory. It needs SEMAPPS_REDIS_TRANSPORTER_URL (and
 * SEMAPPS_MOLECULER_NAMESPACE when the provider sets one), as the provider itself reads them. The call is a
 * top-level call from this node, which is what the operator-only actions require.
 */
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);

export async function callProviderAction({ service, action, params, env = process.env }) {
  const { ServiceBroker } = require('moleculer');
  const { RdfJSONSerializer } = require('../../RdfJSONSerializer.mts');
  const { validateRedisTransporterUrl } = require('../../config/moleculer-fabric.js');
  const transporter = validateRedisTransporterUrl(env.SEMAPPS_REDIS_TRANSPORTER_URL);
  if (!transporter) throw new Error('SEMAPPS_REDIS_TRANSPORTER_URL is required to reach the provider');
  const broker = new ServiceBroker({
    nodeID: `staging-operator-${process.pid}-${Date.now()}`,
    ...(env.SEMAPPS_MOLECULER_NAMESPACE ? { namespace: env.SEMAPPS_MOLECULER_NAMESPACE } : {}),
    transporter,
    serializer: new RdfJSONSerializer(),
    logger: false,
    requestTimeout: 0
  });
  await broker.start();
  try {
    await broker.waitForServices([service], 30000);
    return await broker.call(`${service}.${action}`, params, { timeout: 0 });
  } finally {
    await broker.stop();
  }
}
