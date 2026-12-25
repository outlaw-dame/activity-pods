import { plcSubmissionEnabled } from './atproto-plc-directory-policy.mts';

/**
 * Releasing a WebID, private signing keys or an account name after a possibly
 * submitted did:plc genesis creates a permanent identity split. Neither an
 * RPC error nor a timeout implies the PLC directory rejected the operation.
 */
export function mustPreserveFailedSignup(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.NODE_ENV === 'production' || plcSubmissionEnabled(env);
}
