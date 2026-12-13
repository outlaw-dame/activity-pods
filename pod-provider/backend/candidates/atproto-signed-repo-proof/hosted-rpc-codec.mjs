/** Shared canonical, bounded authenticated envelope for hosted helper RPC.
 * The calling protocol chooses fixed domains and supplies its own refusal.
 */
import crypto from 'node:crypto';
import wire from '../../services/utils/atproto-account-coordinator-client.mts';
export const digest = raw => crypto.createHash('sha256').update(raw,'utf8').digest('hex');
export function exact(value,keys){
  return value!==null && typeof value==='object' && Object.getPrototypeOf(value)===Object.prototype &&
    Object.keys(value).length===keys.length && keys.every((key,index)=>Object.keys(value)[index]===key);
}
export const matches=(value,pattern)=>typeof value==='string'&&pattern.test(value);
export function makeEnvelopeCodec(refuse){
  return Object.freeze({
    decode(envelope,secret,domain){
      if(!exact(envelope,['raw','mac'])||typeof envelope.raw!=='string'||
         Buffer.byteLength(envelope.raw,'utf8')>2048||!wire.verifyMac(secret,domain,envelope.raw,envelope.mac))refuse();
      let value;
      try{value=JSON.parse(envelope.raw);}catch{refuse();}
      if(JSON.stringify(value)!==envelope.raw)refuse();
      return value;
    },
    envelope(value,secret,domain){
      const raw=JSON.stringify(value);
      if(typeof raw!=='string'||Buffer.byteLength(raw,'utf8')>2048)refuse();
      return Object.freeze({raw,mac:wire.computeMac(secret,domain,raw)});
    }
  });
}
