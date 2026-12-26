/** Shared owner-only provider role configuration. Service factories select
 * fixed login names and file keys, never request parameters. */
import crypto from 'node:crypto';
import mode from '../../utils/paper-release-mode.mts';
import scope from '../../utils/paper-deployment-scope.mts';
const digest=x=>crypto.createHash('sha256').update(x,'utf8').digest('hex');
function deny(){throw Object.assign(Error('Hosted provider role configuration refused'),{code:'HOSTED_PROVIDER_ROLE_CONFIG_REFUSED',retryable:false});}
function exact(o,keys){return o&&Object.getPrototypeOf(o)===Object.prototype&&Object.keys(o).length===keys.length&&keys.every(k=>Object.hasOwn(o,k));}
export function loadHostedProviderRoleConfig({filenameKey,roles,extraKeys=[],validateExtra=()=>({})}){
  try{
    const authorization=mode.hostedStagingAuthorization();
    if(!authorization?.postgresCaSha256)deny();
    const keys=['PAPER_STAGING_AUTHORIZATION_FILE',filenameKey,'PAPER_PROVIDER_POSTGRES_CA_FILE'];
    const files=keys.map(k=>process.env[k]);
    const contents=files.map(f=>mode.readOwnerOnlyFile(f)),snapshots=contents.map(digest);
    const data=JSON.parse(contents[1]);
    if(!exact(data,['appClientId',...Object.values(roles).map(r=>r.field),...extraKeys]))deny();
    const app=new URL(data.appClientId);
    if(app.href!==data.appClientId||app.origin!==authorization.origins.callback||
       app.username||app.password||app.search||app.hash||data.appClientId.length>256)deny();
    const ssl=scope.postgresTls();
    const settings=Object.freeze(Object.fromEntries(Object.entries(roles).map(([role,{login,field}])=>{
      const dsn=data[field];
      if(typeof dsn!=='string'||dsn.length>2048||!scope.isScopedPostgresUrl(dsn,login))deny();
      const url=new URL(dsn),password=decodeURIComponent(url.password);
      if(password.length<32||password.length>256)deny();
      for(let i=0;i<password.length;i++){const code=password.charCodeAt(i);if(code<32||code===127)deny();}
      return [role,Object.freeze({host:authorization.postgres.host,port:5432,database:authorization.postgres.database,user:login,password,
        ssl,max:2,connectionTimeoutMillis:2500,statement_timeout:4000,query_timeout:5000,idleTimeoutMillis:5000,allowExitOnIdle:true})];
    })));
    if(new Set(Object.values(settings).map(x=>x.password)).size!==Object.keys(settings).length)deny();
    const extra=Object.freeze(validateExtra(data,authorization));
    const bound=JSON.stringify(authorization);
    const assertCurrent=()=>{
      try{
        if(JSON.stringify(mode.hostedStagingAuthorization())!==bound||
          keys.some((key,i)=>process.env[key]!==files[i]||digest(mode.readOwnerOnlyFile(files[i]))!==snapshots[i])||
          scope.postgresTls().ca!==ssl.ca)deny();
      }catch{deny();}
      return true;
    };
    assertCurrent();
    return Object.freeze({authorization,appClientId:data.appClientId,assertCurrent,settings,extra});
  }catch{deny();}
}
