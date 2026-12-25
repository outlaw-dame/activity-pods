/** Nonactivated service-owned pending consent issuance. The only caller
 * evidence is the browser session hash from the existing enrollment handler.
 * No app-selected scope, owner, permissions, operation ID or grant URI.
 */
import {loadHostedProviderRoleConfig} from './hosted-provider-role-config.mjs';
import {openHostedNativeSql} from './account-reservation-authority.mjs';
import coordinator from '../../services/utils/atproto-account-coordinator-client.mts';
const SQL='SELECT paper_account_reservation_proof.hosted_begin_session_owner_consent($1,$2,$3,$4,$5) AS ok';
function deny(){throw Object.assign(Error('Hosted pending owner consent requires reconciliation'),{code:'HOSTED_CONSENT_ISSUER_REFUSED',retryable:false});}
export function loadHostedConsentIssuerConfig(){
  return loadHostedProviderRoleConfig({filenameKey:'PAPER_CONSENT_ISSUER_CONFIG_FILE',
    roles:{'consent-issuer':{login:'paper_atproto_consent_issuer_login',field:'postgresDsn'}},
    extraKeys:['browserOrigin'],validateExtra(data,authorization){
      if(![authorization.origins.provider,authorization.origins.callback].includes(data.browserOrigin))deny();
      return {browserOrigin:data.browserOrigin};
    }});
}
export async function openHostedConsentIssuer(){
  const config=loadHostedConsentIssuerConfig(),providerId=config.authorization.origins.provider,
    appClientId=config.appClientId,appScope=coordinator.appScopeForClientId(appClientId),origin=config.extra.browserOrigin;
  let connection,closed=false,active=0;
  const admit=()=>{if(closed)deny();config.assertCurrent();};
  try{
    connection=await openHostedNativeSql({authorization:config.authorization,assertCurrent:admit,
      postgres:config.settings['consent-issuer']},'consent-issuer');
    return Object.freeze({
      async reserve(input={}){
        if(active>=2||!input||Object.getPrototypeOf(input)!==Object.prototype||
          Object.keys(input).sort().join()!=='origin,providerId,tokenHash'||input.providerId!==providerId||
          input.origin!==origin||!Buffer.isBuffer(input.tokenHash)||input.tokenHash.length!==32)deny();
        active++;
        try{
          admit();
          const result=await connection.query(SQL,[providerId+'/provider',appScope,appClientId,origin,Buffer.from(input.tokenHash)]);
          admit();
          if(result.rowCount!==1||result.rows[0]?.ok!==true)deny();
          return true;
        }catch{deny();}finally{active--;}
      },
      async close(){if(!closed){closed=true;await connection.close();}}
    });
  }catch{closed=true;await connection?.close();deny();}
}
