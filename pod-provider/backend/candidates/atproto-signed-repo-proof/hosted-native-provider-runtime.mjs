/** Explicit provider-local hosted continuation runtime, never autoloaded.
 * No HTTP/Moleculer action, production signup fuse or arbitrary pool export.
 * Existing signed provider deployment, pinned PG TLS and scoped SQL roles
 * are authoritative. Config contains two independent role passwords.
 */
import {loadHostedProviderRoleConfig} from './hosted-provider-role-config.mjs';
import {openHostedNativeSql} from './account-reservation-authority.mjs';
import {makeHostedNativeAccountWriter,makeHostedNativeIdentityWriter,
  makeHostedNativeAccountContinuation,makeHostedIdentityContinuation} from './hosted-native-account-continuation.mjs';
function deny(){throw Object.assign(Error('Hosted native provider runtime refused'),{code:'HOSTED_NATIVE_PROVIDER_RUNTIME_REFUSED',retryable:false});}

export function loadHostedNativeProviderConfig(){
  try{
    return loadHostedProviderRoleConfig({filenameKey:'PAPER_PROVIDER_NATIVE_CONFIG_FILE',roles:{
      'native-signup':{login:'paper_hosted_native_signup_login',field:'signupPostgresDsn'},
      'native-identity':{login:'paper_hosted_native_identity_login',field:'identityPostgresDsn'}
    }});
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
export async function openHostedNativeProviderRuntime({authService,composeNativeIdentity}={}){
  // Do not claim credentials or identities before a provider-owned native
  // service composition has been explicitly installed. No generic fallback.
  if(typeof composeNativeIdentity!=='function')deny();
  const writers=await openHostedNativeProviderWriters();
  try{
    const create=makeHostedNativeAccountContinuation({writer:writers.accountWriter,admit:writers.admit});
    const recover=makeHostedNativeAccountContinuation({writer:writers.accountWriter,admit:writers.admit,recoveryOnly:true});
    const provision=makeHostedIdentityContinuation({writer:writers.identityWriter,admit:writers.admit,authService,composeNativeIdentity});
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
