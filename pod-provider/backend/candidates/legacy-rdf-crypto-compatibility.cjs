'use strict';
// Synthetic local fixtures. Resolve through each actual legacy consumer.
const assert = require('node:assert/strict');
const {createRequire} = require('node:module');
const from = name => createRequire(require.resolve(name));
async function main(){
  const vc = from('vc-js');
  const legacy = ['crypto-ld','jsonld-signatures','rdf-canonize'].map(name=>createRequire(vc.resolve(name)));
  for(const resolve of legacy){
    assert.equal(resolve('node-forge/package.json').version,'1.4.1');
    const forge=resolve('node-forge');
    assert.equal(forge.md.sha256.create().update('abc').digest().toHex(),
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  }
  const {RSAKeyPair}=vc('crypto-ld');
  const controller='https://fixture.invalid/owner',id=controller+'#key';
  const key=await RSAKeyPair.generate({id,controller,keySize:2048});
  const data=Buffer.from('Papel synthetic legacy RDF signature');
  const signature=await key.signer().sign({data});
  assert.equal(await key.verifier().verify({data,signature}),true);
  assert.equal(await key.verifier().verify({data:Buffer.from('different'),signature}),false);
  const rdf=vc('rdf-canonize');
  const fixture='_:a <urn:p> "proof" .\n';
  const canonical=await rdf.canonize(rdf.NQuads.parse(fixture),{algorithm:'URDNA2015',format:'application/n-quads'});
  assert.equal(canonical,'_:c14n0 <urn:p> "proof" .\n');
  assert.equal(typeof vc('jsonld-signatures').verify,'function');
  console.log('LEGACY_RDF_CRYPTO_COMPATIBILITY forge=1.4.1 rsaSignVerify=true tamperDenied=true canonicalization=true');
}
main().catch(e=>{console.error(e?.code||e?.name||'LEGACY_RDF_CRYPTO_FAILED');process.exitCode=1});
