'use strict';
const fs = require('node:fs');
const assert = require('node:assert/strict');
const {createRequire} = require('node:module');
const mode = process.argv[2];
const baseline = mode === 'baseline';
const parents = [['@semapps/jsonld','3.3.2'],['@semapps/triplestore','3.3.2'],['vc-js','2.0.2']];
const xmlType='http://www.w3.org/1999/02/22-rdf-syntax-ns#XMLLiteral';
async function main(){
  const results=[];
  for(const [parent,version] of parents){
    const req=createRequire(require.resolve(parent+'/package.json'));
    const manifest=req.resolve('jsonld/package.json');
    assert.equal(req('jsonld/package.json').version,version);
    const legacy=createRequire(manifest);
    const xmlPackage=legacy('xmldom/package.json');
    assert.equal(xmlPackage.name,baseline?'xmldom':'@xmldom/xmldom');
    assert.equal(xmlPackage.version,baseline?'0.1.19':'0.9.12');
    const {DOMImplementation}=legacy('xmldom');
    const Rdfa=legacy('./lib/Rdfa.js');
    const parser=new Rdfa();
    const subject='urn:papel:subject',predicate='urn:papel:label';
    const fixture = node => ({
      getSubjects:()=>[subject],
      getSubjectTriples:()=>({predicates:{[predicate]:{objects:[{type:xmlType,value:[node]}]}}})
    });
    const doc=new DOMImplementation().createDocument('urn:papel:xml','p:label',null);
    doc.documentElement.setAttribute('id','fixture');
    doc.documentElement.appendChild(doc.createTextNode('Papel & data'));
    const rdf=parser.parse(fixture(doc.documentElement));
    const literal=rdf['@default'][0].object;
    assert.equal(literal.datatype,xmlType);
    assert.match(literal.value,/Papel &amp; data/);
    const jsonld=req('jsonld');
    const canonical=await jsonld.normalize({
      '@context':{label:predicate},'@id':subject,label:'Papel & data'
    },{algorithm:'URDNA2015',format:'application/n-quads'});
    assert.match(canonical,/Papel & data/);
    results.push({parent,version,rdf,canonical});
    if(!baseline){
      const invalidFixtures = [
        ['double hyphen comment', d => d.createComment('invalid--comment')],
        ['trailing hyphen comment', d => d.createComment('invalid-')],
        ['CDATA delimiter', d => {
          const node = d.createCDATASection('valid');
          node.data = 'invalid]]>data';
          return node;
        }],
        ['illegal XML character', d => d.createTextNode('invalid\u0001text')],
        ['invalid processing instruction target', d => {
          const node = d.createProcessingInstruction('valid', 'data');
          node.target = 'invalid target';
          return node;
        }]
      ];
      for (const [label, makeNode] of invalidFixtures) {
        const invalid = new DOMImplementation().createDocument(null, 'root', null);
        invalid.documentElement.appendChild(makeNode(invalid));
        assert.throws(
          () => parser.parse(fixture(invalid.documentElement)),
          {name: 'InvalidStateError'},
          parent + ': RDFa serializer must reject ' + label
        );
      }
    }
  }
  if(baseline)fs.writeFileSync(process.argv[3],JSON.stringify(results));
  else assert.deepEqual(results,JSON.parse(fs.readFileSync(process.argv[3],'utf8')));
  console.log(mode+': legacy RDFa XML literals and URDNA2015 canonical output verified for three parent dependencies');
}
main().catch(e=>{console.error(e);process.exitCode=1});
