'use strict';
// Verify the actual legacy RDFa serializer consumers, not just the alias.
const assert=require('node:assert/strict');
const {createRequire}=require('node:module');
const {dirname,join}=require('node:path');
const from=name=>createRequire(require.resolve(name));
const XML_LITERAL='http://www.w3.org/1999/02/22-rdf-syntax-ns#XMLLiteral';
const subject='urn:fixture:subject',predicate='urn:fixture:predicate';
const expected='<ex:label xmlns:ex="urn:example">A &amp; B</ex:label>';
async function main(){
  for(const consumer of ['@semapps/jsonld','@semapps/triplestore','vc-js']){
    const resolve=from(consumer),entry=resolve.resolve('jsonld'),jsonld=resolve('jsonld'),local=createRequire(entry);
    const pkg=local('xmldom/package.json');
    assert.equal(pkg.name,'@xmldom/xmldom');
    assert.equal(pkg.version,'0.9.12');
    const {DOMParser,XMLSerializer}=local('xmldom');
    const parser=new DOMParser();
    const doc=parser.parseFromString(expected,'application/xml');
    assert.equal(new XMLSerializer().serializeToString(doc.documentElement),expected);
    assert.throws(()=>parser.parseFromString('<a/><b/>','application/xml'));
    const rdfa=local(join(dirname(entry),'Rdfa.js'));
    const dataset=new rdfa().parse({
      getSubjects:()=>[subject],
      getSubjectTriples:()=>({predicates:{[predicate]:{objects:[{type:XML_LITERAL,value:[doc.documentElement]}]}}})
    });
    assert.equal(dataset['@default'][0].object.value,expected);
    assert.equal(dataset['@default'][0].object.datatype,XML_LITERAL);
    const nquads=await jsonld.toRDF({'@id':subject,[predicate]:'value'},{format:'application/n-quads'});
    assert.equal(nquads,'<'+subject+'> <'+predicate+'> "value" .\n');
  }
  console.log('LEGACY_RDFA_XML_COMPATIBILITY maintainedAlias=true rdfaSerializer=true malformedXmlDenied=true jsonldToRdf=true');
}
main().catch(error=>{console.error(error?.code||error?.name||'LEGACY_RDFA_XML_FAILED');process.exitCode=1});
