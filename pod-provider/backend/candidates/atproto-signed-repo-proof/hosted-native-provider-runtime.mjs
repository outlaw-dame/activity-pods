/** Explicit provider-local hosted continuation runtime, never autoloaded.
 * No HTTP/Moleculer action, production signup fuse or arbitrary pool export.
 * Existing signed provider deployment, pinned PG TLS and scoped SQL roles
 * are authoritative. Config contains two independent role passwords.
 */
import crypto from 'node:crypto';
import mode from '../../utils/paper-release-mode.js';
import scope from '../../utils/paper-deployment-scope.js';
import {openHostedNativeSql} from './account-reservation-authority.mjs';
import {makeHostedNativeAccountWriter,makeHostedNativeIdentityWriter,
  makeHostedNativeAccountContinuation,makeHostedIdentityContinuation} from './hosted-native-account-continuation.mjs';
const LOGIN=Object.freeze({'native-signup':'paper_hosted_native_signup_login','native-identity':'paper_hosted_native_identity_login'});
const digest=x=>crypto.createHash('sha256').update(x,'utf8').digest('hex');
function deny(){throw Object.assign(Error('Hosted native provider runtime refused'),{code:'HOSTED_NATIVE_PROVIDER_RUNTIME_REFUSED',retryable:false});}
function exact(o,keys){return o&&Object.getPrototypeOf(o)===Object.prototype&&Object.keys(o).length===keys.length&&keys.every(k=>Object.hasOwn(o,k));}

export function loadHostedNativeProviderConfig(){
  try{
    const authorization=mode.hostedStagingAuthorization();
    if(!authorization?.postgresCaSha256)deny();
    const files=[process.env.PAPER_STAGING_AUTHORIZATION_FILE,process.env.PAPER_PROVIDER_NATIVE_CONFIG_FILE,process.env.PAPER_PROVIDER_POSTGRES_CA_FILE];
    const snapshots=files.map(f=>digest(mode.readOwnerOnlyFile(f)));
    const raw=mode.readOwnerOnlyFile(files[1]),data=JSON.parse(raw);
    if(!exact(data,['appClientId','signupPostgresDsn','identityPostgresDsn']))deny();
    const app=new URL(data.appClientId);
    if(app.href!==data.appClientId||app.origin!==authorization.origins.callback||
       app.username||app.password||app.search||app.hash||data.appClientId.length>256)deny();
    const ssl=scope.postgresTls();
    const settings=Object.freeze(Object.fromEntries(Object.entries(LOGIN).map(([role,login])=>{
      const dsn=data[role==='native-signup'?'signupPostgresDsn':'identityPostgresDsn'];
      if(typeof dsn!=='string'||dsn.length>2048||!scope.isScopedPostgresUrl(dsn,login))deny();
      const url=new URL(dsn),password=decodeURIComponent(url.password);
      if(password.length<32||password.length>256)deny();
      for(let i=0;i<password.length;i++){
        const code=password.charCodeAt(i);
        if(code<32||code===127)deny();
      }
      return [role,Object.freeze({host:authorization.postgres.host,port:5432,database:authorization.postgres.database,user:login,password,
        ssl,max:2,connectionTimeoutMillis:2500,statement_timeout:4000,query_timeout:5000,idleTimeoutMillis:5000,allowExitOnIdle:true})];
    })));
    if(settings['native-signup'].password===settings['native-identity'].password)deny();
    const bound=JSON.stringify(authorization);
    const assertCurrent=()=>{
      try{
        if(JSON.stringify(mode.hostedStagingAuthorization())!==bound||
           [process.env.PAPER_STAGING_AUTHORIZATION_FILE,process.env.PAPER_PROVIDER_NATIVE_CONFIG_FILE,process.env.PAPER_PROVIDER_POSTGRES_CA_FILE]
             .some((f,i)=>f!==files[i]||digest(mode.readOwnerOnlyFile(f))!==snapshots[i]))deny();
        if(scope.postgresTls().ca!==ssl.ca)deny();
      }catch{deny();}
      return true;
    };
    assertCurrent();
    return Object.freeze({authorization,appClientId:data.appClientId,assertCurrent,settings});
  }catch{deny();}
}

// Service-owned factory. Each role admits only its exact fixed routines,
// rechecks role/CA/deployment on every operation and disposes failed SQL
// connections. No SQL connection or credential is returned to callers.
export async function openHostedNativeProviderWriters(){
  const base=loadHostedNativeProviderConfig();
  let signup,identity,closed=false;
  const admit=()=>{if(closed)deny();base.assertCurrent();};
  const config=role=>Object.freeze({authorization:base.authorization,postgres:base.settings[role],assertCurrent:admit});
  try{
    signup=await openHostedNativeSql(config('native-signup'),'native-signup');
    identity=await openHostedNativeSql(config('native-identity'),'native-identity');
    admit();
    const common={admit,providerOrigin:base.authorization.origins.provider,appClientId:base.appClientId};
    const accountWriter=makeHostedNativeAccountWriter({...common,query:signup.query});
    const identityWriter=makeHostedNativeIdentityWriter({...common,query:identity.query});
    return Object.freeze({accountWriter,identityWriter,admit,async close(){
      if(closed)return;closed=true;
      try{await identity.close();}finally{await signup.close();}
    }});
  }catch{
    closed=true;
    try{await identity?.close();}finally{await signup?.close();}
    deny();
  }
}
export async function openHostedNativeProviderRuntime({authService}={}){
  const writers=await openHostedNativeProviderWriters();
  try{
    const create=makeHostedNativeAccountContinuation({writer:writers.accountWriter,admit:writers.admit});
    const recover=makeHostedNativeAccountContinuation({writer:writers.accountWriter,admit:writers.admit,recoveryOnly:true});
    const provision=makeHostedIdentityContinuation({writer:writers.identityWriter,admit:writers.admit,authService});
    let active=0;
    const run=async(prepare,{ctx,api,settlement}={})=>{
      if(active>=4)deny();
      active++;
      try{
        writers.admit();
        // Both phases share the exact authenticated original snapshot, not
        // caller-mutated profile, cookie, headers or idempotency parameters.
        const snapshot={broker:ctx.broker,params:structuredClone(ctx.params),meta:{$headers:structuredClone(ctx.meta?.$headers||{})}};
        const native=await prepare({ctx:snapshot,api,settlement:structuredClone(settlement)});
        writers.admit();
        return await provision({ctx:snapshot,api,native});
      }catch{deny();}
      finally{active--;}
    };
    // Separate provider-owned methods: never automatically retry create on
    // ambiguous outcomes, and never choose recovery from HTTP parameters.
    return Object.freeze({continueSignup:input=>run(create,input),
      recoverSignup:input=>run(recover,input),lookupPendingOwner:writers.identityWriter.lookupPendingOwner,
      bindAndBeginEnrollment:writers.identityWriter.bindAndBeginEnrollment,close:writers.close});
  }catch{await writers.close();deny();}
}
