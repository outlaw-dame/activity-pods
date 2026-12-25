// NONACTIVATED recovery gate. Existing Redis grants are not trusted to
// authorize signed PDS writes after a Redis-only backup restore.
// This candidate can run ONLY in explicitly disposable test fixtures.
// Production release remains CLOSED until issuer/revoker/hosted PDS and an
// independent PostgreSQL PITR anti-rollback witness are proven together.
import moleculer from 'moleculer';

const { MoleculerError } = moleculer.Errors;
const EPOCH=/^[1-9][0-9]{0,18}$/u;
const MAX=9223372036854775807n;
const GRANT=/^[A-Za-z0-9_-]{32}$/u;

export interface EpochContext {
  call(action: string, params: object): Promise<unknown>;
}

interface ConsentClaim {
  canonicalAccountId: string;
  clientId: string;
  consentGrantId: string;
  scope: string;
}

type ClaimInput = Readonly<Record<string, unknown>>;

export function enabled(): boolean {
  // This runtime still has Redis-only OAuth grant/refresh issuance when the
  // disposable PG epoch candidate is not enabled. Production (and ordinary
  // development) must NEVER silently fall back to that rewindable authority.
  // Source-controlled closed gate: NO environment flag can enable it.
  // A separate reviewed production integration must replace this branch only
  // after independently administered immutable-head and restore acceptance.
  if (process.env.NODE_ENV !== 'test') {
    throw new MoleculerError('PDS OAuth issuer is not released for non-test use',
      503,'PDS_OAUTH_RELEASE_GATE_CLOSED',{retryable:false});
  }
  const configured=process.env.PAPER_OAUTH_PG_EPOCH_DISPOSABLE;
  if(configured===undefined)return false;
  if(configured!=='confirmed'||process.env.NODE_ENV!=='test'||
     process.env.PAPER_OAUTH_PG_RESTORE_DISPOSABLE!=='confirmed'||
     process.env.PAPER_OAUTH_EPOCH_REDIS_DISPOSABLE!=='confirmed') {
    throw new MoleculerError('PostgreSQL OAuth recovery gate is unavailable',
      503,'PG_OAUTH_EPOCH_NOT_RELEASED');
  }
  return true;
}
function invalid(): never {
  throw new MoleculerError('OAuth consent generation is no longer authorized',
    400,'INVALID_GRANT');
}
// A separate restore-witness is mandatory whenever this isolated candidate
// is deliberately enabled. The second PG cluster is NOT an alternate
// issuer or identity authority. It may only deny epochs missing its current
// sealed, immutable receipt. A disconnected/stale witness never falls back
// to Redis or primary PG alone.
function witnessEnabled(): boolean {
  const value=process.env.PAPER_OAUTH_WITNESS_DISPOSABLE;
  if(value===undefined)return false;
  if(value!=='confirmed'||!enabled())
    throw new MoleculerError('Independent OAuth witness is unavailable',
      503,'PG_OAUTH_WITNESS_NOT_RELEASED');
  return true;
}
async function requireWitness(ctx: EpochContext,record: ConsentClaim,epoch: unknown): Promise<void> {
  if(!witnessEnabled())return;
  if(!validEpoch(epoch))invalid();
  let approved: unknown;
  try {
    approved=await ctx.call('oauth-witness-epoch.verify',{
      canonicalAccountId:record.canonicalAccountId,
      clientId:record.clientId,consentGrantId:record.consentGrantId,
      oauthPgRevision:epoch
    });
  }catch{invalid();}
  if(approved!==true)invalid();
}
export function validEpoch(value: unknown): boolean {
  return typeof value==='string'&&EPOCH.test(value)&&BigInt(value)<=MAX;
}
function claim(input: unknown): ConsentClaim {
  const p=input as ClaimInput | null | undefined;
  if(typeof p?.canonicalAccountId!=='string'||
     p.canonicalAccountId.length<8||p.canonicalAccountId.length>2048||
     !p.canonicalAccountId.startsWith('https://')||
     typeof p.clientId!=='string'||p.clientId.length<8||p.clientId.length>2048||
     !p.clientId.startsWith('https://')||
     typeof p.scope!=='string'||p.scope.length<1||p.scope.length>8192||
     !GRANT.test((p.consentGrantId||'') as string))invalid();
  return {
    canonicalAccountId:p.canonicalAccountId,clientId:p.clientId,
    consentGrantId:p.consentGrantId as string,scope:p.scope
  };
}
// Always read the current primary PG generation. No request/session cache.
export async function current(ctx: EpochContext,p: unknown): Promise<string | null> {
  if(!enabled())return null;
  const record=claim(p);
  let revision: unknown;
  try { revision=await ctx.call('oauth-pg-epoch.current',record); }
  catch { invalid(); }
  if(!validEpoch(revision))invalid();
  await requireWitness(ctx,record,revision);
  return revision as string;
}
// Each minted refresh, rotated refresh and access-token introspection must
// compare the EXACT originally authorized revision and grant/scope binding.
export async function verify(ctx: EpochContext,input: unknown): Promise<true> {
  const p=input as ClaimInput;
  if(!enabled())return true;
  const record=claim(p);
  if(!validEpoch(p.oauthPgRevision))invalid();
  let granted: unknown;
  try {
    granted=await ctx.call('oauth-pg-epoch.verify',
      {...record,oauthPgRevision:p.oauthPgRevision});
  } catch { invalid(); }
  if(granted!==true)invalid();
  await requireWitness(ctx,record,p.oauthPgRevision);
  return true;
}
