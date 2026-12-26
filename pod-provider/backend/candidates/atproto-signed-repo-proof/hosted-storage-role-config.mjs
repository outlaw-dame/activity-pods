/** Owner-only signed native and protected storage role configuration.
 * Fixed role selects the file names and credential; never caller input. */
import crypto from 'node:crypto';
import mode from '../../utils/paper-release-mode.mts';
const hash=v=>crypto.createHash('sha256').update(v).digest('hex');
function deny(){throw Object.assign(Error('Hosted storage role configuration refused'),{code:'HOSTED_STORAGE_ROLE_CONFIG_REFUSED',retryable:false});}
export function loadHostedStorageRoleConfig(role,env=process.env){
  if(!['projector','attestor','native-pod-data','native-sai-reader'].includes(role))deny();
  const native=role==='native-pod-data',reader=role==='native-sai-reader',
    prefix=reader?'PAPER_NATIVE_SAI_READER_':native?'PAPER_NATIVE_POD_':'PAPER_PROTECTED_RDF_';
  const fields=['PAPER_STAGING_AUTHORIZATION_FILE',prefix+'AUTHORIZATION_FILE',prefix+'CREDENTIAL_FILE',prefix+'CA_FILE'];
  const files=fields.map(key=>env[key]);
  const [base,authorizationText,raw,ca]=files.map(mode.readOwnerOnlyFile);
  const verify=()=>reader?mode.hostedNativeSaiReaderAuthorization(authorizationText,base,{env}):
    native?mode.hostedNativePodAuthorization(authorizationText,base,{env}):
    mode.hostedProtectedRdfAuthorization(authorizationText,base,role,{env});
  const p=verify(),secret=JSON.parse(raw);
  if(!secret||Object.keys(secret).join()!=='password'||typeof secret.password!=='string'||
    !/^[a-f0-9]{64}$/u.test(secret.password)||hash(secret.password)!==p.credentialSha256)deny();
  const snapshots=[base,authorizationText,raw,ca].map(hash);
  const assertCurrent=()=>{
    if(fields.some((key,i)=>env[key]!==files[i]||hash(mode.readOwnerOnlyFile(files[i]))!==snapshots[i]))deny();
    verify();
  };
  assertCurrent();
  return Object.freeze({assertCurrent,authorization:Object.freeze({...p,fuseki:p.storageOrigin,
    fusekiTls:Object.freeze({caSha256:p.caSha256,certSha256:p.certSha256})}),
    credential:'Basic '+Buffer.from((native?'admin':'hosted-'+role)+':'+secret.password).toString('base64')});
}
