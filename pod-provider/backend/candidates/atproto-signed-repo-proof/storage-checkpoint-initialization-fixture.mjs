/** Test-only simulated independent one-shot claim. No custody certification. */
import assert from 'node:assert/strict';
import {Buffer} from 'node:buffer';
export function makeDisposableInitializationClaim(subject,{loseAck=false}={}){
  assert.equal(process.env.NODE_ENV,'test');
  assert.equal(process.env.PAPER_HOSTED_RESERVATION_TLS_FIXTURE,'confirmed');
  let retained=null,creates=0;
  const claim=Object.freeze({
    async read(s,signal){assert.deepEqual(s,subject);assert.equal(signal.aborted,false);return retained===null?null:Buffer.from(retained);},
    async consumeIfAbsent(s,bytes,signal){
      assert.deepEqual(s,subject);assert.equal(signal.aborted,false);
      if(retained!==null)return Object.freeze({created:false});
      retained=Buffer.from(bytes);creates++;
      if(loseAck)throw Error('disposable lost initialization claim acknowledgement');
      return Object.freeze({created:true});
    }
  });
  return Object.freeze({claim,count:()=>creates});
}
