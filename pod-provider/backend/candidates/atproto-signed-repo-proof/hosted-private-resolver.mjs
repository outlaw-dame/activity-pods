/** Internal hosted transport address selection. No ambient proxy or fallback.
 * A timed-out OS lookup holds its slot until it settles. This bounds the
 * number of outstanding lookups even when DNS stops responding.
 */
import net from 'node:net';
import os from 'node:os';
import dns from 'node:dns/promises';

export function isPrivateAddress(address) {
  if(typeof address!=='string')return false;
  if(net.isIPv6(address))return /^f[cd][a-f0-9]{2}:/i.test(address);
  if(!net.isIPv4(address))return false;
  const [a,b]=address.split('.').map(Number);
  return a===10||(a===172&&b>=16&&b<=31)||(a===192&&b===168);
}
export function makePrivateResolver({lookup=dns.lookup,interfaces=os.networkInterfaces,
  unavailable,maxPending=4,deadlineMs=1500}={}) {
  if(typeof unavailable!=='function'||typeof lookup!=='function'||typeof interfaces!=='function'||
     !Number.isSafeInteger(maxPending)||maxPending<1||maxPending>4||
     !Number.isSafeInteger(deadlineMs)||deadlineMs<1||deadlineMs>1500)throw Error('Invalid private resolver configuration');
  let pending=0;
  return async function resolve(domain,local=false){
    if(typeof domain!=='string'||! /^[a-z0-9-]{1,63}\.railway\.internal$/u.test(domain)||
       pending>=maxPending)throw unavailable();
    pending++;
    let timer;
    try{
      const work=Promise.resolve().then(()=>lookup(domain,{all:true})).finally(()=>{pending--;});
      const records=await Promise.race([work,new Promise((_,reject)=>{
        timer=setTimeout(()=>reject(unavailable()),deadlineMs);
      })]);
      if(!Array.isArray(records)||!records.length||records.length>32||
         records.some(r=>!r||!isPrivateAddress(r.address)))throw unavailable();
      // Do not resolve again when connecting. Use this exact numeric address
      // while retaining the signed DNS name for TLS SNI and certificate checks.
      if(!local)return records[0].address;
      const addresses=new Set(Object.values(interfaces()).flat()
        .filter(x=>x&&!x.internal).map(x=>x.address));
      const selected=records.find(r=>addresses.has(r.address));
      if(!selected)throw unavailable();
      return selected.address;
    }catch{throw unavailable();}finally{clearTimeout(timer);}
  };
}
