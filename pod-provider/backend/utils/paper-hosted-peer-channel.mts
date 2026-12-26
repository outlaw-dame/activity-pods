// A channel file is owner-only, distinct from the existing role configuration.
// No helper SQL or storage credential enters the provider's channel object.
import crypto from 'node:crypto';
import {hostedPeerAuthorization,peerChannelFile,readOwnerOnlyFile} from './paper-release-mode.mts';
import {validateMutualTls} from './paper-hosted-helper-transport.mts';

/** A helper role's admitted configuration (utils/paper-hosted-helper-config.mts), in the parts read here. */
interface PeerHelperConfig {
  authorization: { role: string };
  assertCurrent: () => unknown;
  credentials: { providerMacKey?: unknown; issuerMacKey?: unknown; fusekiAdminPassword?: unknown; podDataPassword?: unknown };
  postgres: { password?: unknown };
}
export interface PeerChannelOptions {
  config?: PeerHelperConfig;
  env?: NodeJS.ProcessEnv;
  now?: () => number;
}

function refuse(): never{throw Object.assign(Error('Hosted peer channel refused'),{code:'HOSTED_PEER_CHANNEL_REFUSED'});}
const hash=(value: crypto.BinaryLike)=>crypto.createHash('sha256').update(value).digest('hex');
function exact(value: unknown,fields: readonly string[]): boolean{
  return (value&&Object.getPrototypeOf(value)===Object.prototype&&
    Object.keys(value).length===fields.length&&fields.every(k=>Object.hasOwn(value,k))) as boolean;
}
export function loadHostedPeerChannel(channel: string,role: string,{config,env=process.env,now=()=>Date.now()}: PeerChannelOptions={}){
  try{
    if(role!=='provider'){
      if(!config||config.authorization.role!==role)refuse();
      config.assertCurrent();
    }else if(config!==undefined)refuse();
    const filename=peerChannelFile(channel,role,env);
    const raw=readOwnerOnlyFile(filename),value=JSON.parse(raw);
    if(!exact(value,['authorization','caPem','certPem','keyPem','macKey','claimIssuerPublicKeyPem'])||
       typeof value.authorization!=='string')refuse();
    const link=hostedPeerAuthorization(value.authorization,channel,role,{env,now});
    const own=role==='provider'?link.provider:link.helper,peer=role==='provider'?link.helper:link.provider;
    if(typeof value.macKey!=='string'||! /^[A-Za-z0-9_-]{43}$/u.test(value.macKey))refuse();
    const mac=Buffer.from(value.macKey,'base64url');
    if(mac.length!==32||mac.toString('base64url')!==value.macKey||hash(mac)!==link.macSha256)refuse();
    if(role==='coordinator'&&(value.macKey!==(config as PeerHelperConfig).credentials.providerMacKey||
       value.macKey===(config as PeerHelperConfig).credentials.issuerMacKey))refuse();
    if(config&&(value.macKey===config.postgres.password||value.macKey===config.credentials.fusekiAdminPassword||
       value.macKey===config.credentials.podDataPassword))refuse();
    if(typeof value.claimIssuerPublicKeyPem!=='string'||value.claimIssuerPublicKeyPem.length>2048||
       !value.claimIssuerPublicKeyPem.startsWith('-----BEGIN PUBLIC KEY-----\n')||
       !value.claimIssuerPublicKeyPem.trimEnd().endsWith('-----END PUBLIC KEY-----')||
       (value.claimIssuerPublicKeyPem.match(/-----BEGIN /g)||[]).length!==1)refuse();
    const publicKey=crypto.createPublicKey(value.claimIssuerPublicKeyPem);
    if(publicKey.asymmetricKeyType!=='ed25519'||hash(publicKey.export({type:'spki',format:'der'}))!==link.claimIssuerKeySha256)refuse();
    const mutual=validateMutualTls(value,{caPin:link.caSha256,domain:own.domain,localPin:own.certSha256,
      peerDomain:peer.domain,peerPin:peer.certSha256});
    const snapshot=hash(raw),admitted=JSON.stringify(link);
    const assertCurrent=()=>{
      try{
        config?.assertCurrent();
        if(peerChannelFile(channel,role,env)!==filename||hash(readOwnerOnlyFile(filename))!==snapshot||
           JSON.stringify(hostedPeerAuthorization(value.authorization,channel,role,{env,now}))!==admitted)refuse();
        mutual.assertCertificatesCurrent();
      }catch{refuse();}
    };
    assertCurrent();
    const transport=Object.freeze({role,channel,domain:own.domain,peerDomain:peer.domain,tls:mutual.tls,
      assertCurrent,assertPeer:mutual.assertPeer});
    return Object.freeze({transport,macKey:value.macKey,publicKey,providerOrigin:link.providerOrigin,authorization:link,assertCurrent});
  }catch{refuse();}
}
// The candidate proofs import this module whole (import peerChannel from ...), as they did the CommonJS module.
export default {loadHostedPeerChannel};
