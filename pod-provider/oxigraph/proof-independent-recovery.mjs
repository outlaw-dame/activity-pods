/* global fetch, AbortSignal */
import { Buffer } from 'node:buffer';
import console from 'node:console';
import assert from 'node:assert/strict';
import { readFile, writeFile } from 'node:fs/promises';
import { createClient, parseNQuads, fingerprint, sameFingerprint } from '../scripts/triplestore-migration/store.mjs';
if (process.env.CI !== 'true' || process.env.PAPEL_OXIGRAPH_RECOVERY !== 'confirmed' ||
    process.env.STORE_URL !== 'http://127.0.0.1:3062/' || !process.env.STORE_PASSWORD ||
    process.env.RECOVERY_EVIDENCE !== 'measurements/oxigraph-recovery') throw Error('Disposable CI only');
const base = process.env.STORE_URL;
const store = createClient({ url:base, password:process.env.STORE_PASSWORD, kind:'oxigraph' });
const names=['proof-alice','proof-bob'];
const out=process.env.RECOVERY_EVIDENCE;
const snapshot=async()=>Object.fromEntries(await Promise.all(names.map(async n=>[n,fingerprint(parseNQuads(await store.dump(n)))])));
const auth=async()=>{
  const r=await fetch(base+'$/datasets',{signal:AbortSignal.timeout(5000)});
  assert.equal(r.status,401); await r.body?.cancel();
  const wrong=await fetch(base+'$/datasets',{headers:{Authorization:'Basic '+Buffer.from('admin:wrong-fixture-password').toString('base64')},signal:AbortSignal.timeout(5000)});
  assert.equal(wrong.status,401); await wrong.body?.cancel();
};
await auth();
if(process.argv[2]==='prepare'){
  for(const [i,n] of names.entries()){
    await store.createDataset(n);
    await store.update(n,`INSERT DATA {
      <https://fixture.invalid/${n}> <https://fixture.invalid/p> "value-${i}" .
      <https://fixture.invalid/${n}> <https://fixture.invalid/nested> _:b .
      _:b <https://fixture.invalid/p> "en"@en .
      GRAPH <http://semapps.org/webacl> { <https://fixture.invalid/${n}/acl> <https://fixture.invalid/owner> <https://fixture.invalid/${n}> . }
      GRAPH <https://fixture.invalid/metadata> { <https://fixture.invalid/${n}> <https://fixture.invalid/p> "metadata" . }
    }`);
  }
  const before=await snapshot();
  for(const f of Object.values(before)) assert.equal(f.total,5);
  await writeFile(out+'/before.json',JSON.stringify(before));
}else if(process.argv[2]==='verify'){
  const before=JSON.parse(await readFile(out+'/before.json','utf8'));
  const after=await snapshot();
  for(const n of names) assert(sameFingerprint(before[n],after[n]),'restored RDF dataset mismatch');
  await store.update(names[0],'INSERT DATA { <https://fixture.invalid/new> <https://fixture.invalid/p> "after restore" }');
  const final=await snapshot();
  assert.equal(final[names[0]].total,6);
  assert(sameFingerprint(after[names[1]],final[names[1]]),'unrelated dataset changed');
  await writeFile(out+'/result.json',JSON.stringify({ok:true,datasets:2,quads:10,namedGraphs:true,blankNodes:true,adminAuthentication:true,independentWrite:true}));
  console.log(await readFile(out+'/result.json','utf8'));
}else throw Error('Unexpected phase');
