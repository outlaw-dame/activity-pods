'use strict';
// Scan remediation for the published backend digest: parse5 8.1.1 (GHSA-wp8c-jm64-5g84) with the
// matching parse5-htmlparser2-tree-adapter 8.0.2 and parse5-parser-stream 8.1.1, and
// http-cache-semantics 4.3.0 (GHSA-f27v-pv5m-c5g6). parse5 8 and both adapters are ESM-only;
// cheerio 1.x's CommonJS build require()s them, which works because Node >= 22.12 loads ESM from
// require() unflagged (package.json engines: >=22.18.0). Exercises each package through the
// consumers that actually load it: cheerio 1.2.0 (cas, via @semapps/auth's CAS strategy) and
// cheerio 1.0.0 (juice, via email-templates), plus cacheable-request's http-cache-semantics.
// Only synthetic local data: no network.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const {createRequire}=require('node:module');
const from=name=>createRequire(require.resolve(name));
const backend=path.join(__dirname,'..');

function lockedVersions(){
  const lock=JSON.parse(fs.readFileSync(path.join(backend,'package-lock.json'),'utf8')).packages;
  const npm=Object.entries(lock).filter(([k])=>k.includes('node_modules/')).map(([k,v])=>[k.slice(k.lastIndexOf('node_modules/')+13),v.version]);
  const yarn=[];let name;
  for(const line of fs.readFileSync(path.join(backend,'yarn.lock'),'utf8').split('\n')){
    if(line&&!line.startsWith(' ')&&!line.startsWith('#')){const p=line.split(', ')[0].replace(/^"/,'');name=p.slice(0,p.lastIndexOf('@'));}
    const m=/^ {2}version "(.*)"$/.exec(line);if(m&&name)yarn.push([name,m[1]]);
  }
  return {npm,yarn};
}
// parse5 8 does not export ./package.json, so read the version beside the entry each consumer resolves.
function installedVersion(req,name){
  let dir=path.dirname(req.resolve(name));
  while(!dir.endsWith(path.join('node_modules',name)))dir=path.dirname(dir);
  return JSON.parse(fs.readFileSync(path.join(dir,'package.json'),'utf8')).version;
}
const lt=(a,b)=>{const x=a.split(/[.-]/).map(Number),y=b.split(/[.-]/).map(Number);for(let i=0;i<3;i++){if(x[i]!==y[i])return x[i]<y[i];}return false;};
const refused={
  'parse5':v=>lt(v,'8.1.1'),
  'parse5-htmlparser2-tree-adapter':v=>lt(v,'8.0.2'),
  'parse5-parser-stream':v=>lt(v,'8.1.1'),
  'http-cache-semantics':v=>lt(v,'4.3.0')
};

function exercise(label,cheerio){
  assert.equal(typeof cheerio.load,'function',`${label}: cheerio.load`);
  // Default parse5 path (HTML document): select, read, manipulate, serialize.
  const $=cheerio.load('<!doctype html><html><head><title>Fixture</title><meta property="og:title" content="Synthetic &amp; title"></head><body><ul id="l"><li class="a">one</li><li>two</li></ul><p>unclosed<p>next</body></html>');
  assert.equal($('title').text(),'Fixture');
  assert.equal($('meta[property="og:title"]').attr('content'),'Synthetic & title');
  assert.deepEqual($('#l li').map((_,el)=>$(el).text()).get(),['one','two']);
  assert.equal($('li:nth-child(2)').text(),'two');
  assert.equal($('p').length,2,'parse5 closes the implied <p>');
  $('#l').append('<li class="c">three</li>');
  $('li.a').clone().addClass('copy').appendTo('#l');
  assert.equal($('#l li').length,4);
  assert.equal($('li.copy').text(),'one');
  assert.match($.html(),/^<!DOCTYPE html><html><head><title>Fixture<\/title>/);
  assert.equal($('#l').html(),'<li class="a">one</li><li>two</li><li class="c">three</li><li class="a copy">one</li>');
  // Fragment path (parse5 parseFragment with the htmlparser2 tree adapter).
  const f=cheerio.load('<td>cell</td><b>bold</b>',null,false);
  assert.equal(f.html(),'<td>cell</td><b>bold</b>');
  // htmlparser2 XML path, as cas parses CAS service responses and juice parses mail templates.
  const x=cheerio.load('<cas:serviceResponse xmlns:cas="http://www.yale.edu/tp/cas"><cas:authenticationSuccess><cas:user>synthetic</cas:user></cas:authenticationSuccess></cas:serviceResponse>',{xml:true});
  assert.equal(x('cas\\:user').text(),'synthetic');
  // Misnested formatting elements (the adoption-agency path parse5 8.1.1 hardens) stay fast.
  const started=Date.now();
  const deep=cheerio.load('<div>'+'<b><i>'.repeat(5000)+'x'+'</b>'.repeat(5000)+'</div>');
  assert.ok(deep('b').length>0);
  assert.ok(Date.now()-started<5000,`${label}: misnested formatting elements must not go quadratic`);
}

async function main(){
  const [major,minor]=process.versions.node.split('.').map(Number);
  assert.ok(major>22||(major===22&&minor>=12),`require(esm) needs Node >= 22.12, have ${process.versions.node}`);
  for(const [lockName,entries] of Object.entries(lockedVersions())){
    for(const [name,version] of entries){
      if(refused[name]&&refused[name](version))throw new Error(`${lockName} still locks ${name}@${version}`);
    }
  }

  // cheerio 1.2.0 exactly as cas (passport-cas2, @semapps/auth CAS strategy) require()s it.
  const cas=createRequire(createRequire(require.resolve('@semapps/auth')).resolve('passport-cas2'));
  const casCheerio=createRequire(cas.resolve('cas'));
  assert.equal(casCheerio('cheerio/package.json').version,'1.2.0');
  const casCheerioRequire=createRequire(casCheerio.resolve('cheerio'));
  assert.equal(installedVersion(casCheerioRequire,'parse5'),'8.1.1');
  assert.equal(installedVersion(casCheerioRequire,'parse5-htmlparser2-tree-adapter'),'8.0.2');
  assert.equal(installedVersion(casCheerioRequire,'parse5-parser-stream'),'8.1.1');
  exercise('cas cheerio 1.2.0',casCheerio('cheerio'));

  // cheerio 1.0.0 exactly as juice (email-templates) require()s it, then juice itself.
  const juiceRequire=createRequire(from('email-templates').resolve('juice'));
  assert.equal(juiceRequire('cheerio/package.json').version,'1.0.0');
  const juiceCheerioRequire=createRequire(juiceRequire.resolve('cheerio'));
  assert.equal(installedVersion(juiceCheerioRequire,'parse5'),'8.1.1');
  assert.equal(installedVersion(juiceCheerioRequire,'parse5-htmlparser2-tree-adapter'),'8.0.2');
  assert.equal(installedVersion(juiceCheerioRequire,'parse5-parser-stream'),'8.1.1');
  exercise('juice cheerio 1.0.0',juiceRequire('cheerio'));
  const juice=from('email-templates')('juice');
  assert.match(juice('<style>p{margin:0}</style><p>hi</p>',{}),/<p style="margin: 0;">hi<\/p>/);

  // The streaming parser (parse5-parser-stream) through cheerio's stringStream.
  const {stringStream}=casCheerio('cheerio');
  const streamed=await new Promise((resolve,reject)=>{
    const s=stringStream({},(err,$)=>err?reject(err):resolve($));
    s.write('<html><body><a href="/x">li');s.end('nk</a></body></html>');
  });
  assert.equal(streamed('a').attr('href'),'/x');
  assert.equal(streamed('a').text(),'link');

  // ESM import of the same package resolves the same parse5 8 build.
  const esm=await import(casCheerio.resolve('cheerio').replace('/commonjs/','/esm/'));
  assert.equal(esm.load('<p>esm</p>')('p').text(),'esm');

  // http-cache-semantics as cacheable-request uses it.
  const CachePolicy=createRequire(require.resolve('cacheable-request'))('http-cache-semantics');
  assert.equal(createRequire(require.resolve('cacheable-request'))('http-cache-semantics/package.json').version,'4.3.0');
  const policy=new CachePolicy({method:'GET',url:'/x',headers:{}},{status:200,headers:{'cache-control':'max-age=60'}});
  assert.equal(policy.storable(),true);
  assert.ok(policy.timeToLive()>0&&policy.timeToLive()<=60000);
  assert.equal(new CachePolicy({method:'GET',url:'/x',headers:{}},{status:200,headers:{'cache-control':'no-store'}}).storable(),false);

  console.log(`HTML_PARSE5_COMPATIBILITY node=${process.versions.node} parse5=8.1.1 htmlparser2-tree-adapter=8.0.2 parser-stream=8.1.1 cheerio=1.2.0,1.0.0 http-cache-semantics=4.3.0 vulnerableLocksAbsent=true`);
}
main().catch(error=>{console.error(error);process.exitCode=1;});
