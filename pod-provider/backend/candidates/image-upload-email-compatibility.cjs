'use strict';
// Scan remediation for the published backend digest: sharp (via @semapps/ldp), @fastify/busboy
// (via moleculer-web), minimatch (via archiver-utils/glob) and juice (via email-templates, which
// removes cheerio 0.22, css-select 1.2, nth-check 1.0.2, datauri, image-size 0.7 and lodash.pick).
// Exercises each upgraded package through the consumer that actually loads it. Only synthetic
// local data: no network, no mail transport.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const {Readable}=require('node:stream');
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
const lt=(a,b)=>{const x=a.split(/[.-]/).map(Number),y=b.split(/[.-]/).map(Number);for(let i=0;i<3;i++){if(x[i]!==y[i])return x[i]<y[i];}return false;};
const refused={
  'sharp':v=>lt(v,'0.35.5'),
  '@fastify/busboy':v=>lt(v,'3.2.1'),
  'minimatch':v=>v.startsWith('9.')&&lt(v,'9.0.7'),
  'nth-check':v=>lt(v,'2.0.1'),
  'image-size':v=>lt(v,'2.0.3'),
  'lodash.pick':()=>true,
  'datauri':()=>true,
  'juice':v=>lt(v,'11.0.0')
};

async function main(){
  for(const [lockName,entries] of Object.entries(lockedVersions())){
    for(const [name,version] of entries){
      if(refused[name]&&refused[name](version))throw new Error(`${lockName} still locks ${name}@${version}`);
    }
  }

  // sharp exactly as @semapps/ldp's image-processor mixin uses it.
  const ldp=from('@semapps/ldp');
  const sharp=ldp('sharp');
  assert.equal(sharp.versions.sharp,'0.35.6');
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'paper-image-'));
  try{
    for(const format of ['jpeg','png','webp']){
      const file=path.join(dir,`fixture.${format}`);
      await sharp({create:{width:2400,height:1200,channels:3,background:{r:200,g:10,b:10}}})[format]().toFile(file);
      let image=sharp(file);
      const {width,height,format:detected}=await image.metadata();
      assert.equal(detected,format);assert.equal(width,2400);assert.equal(height,1200);
      image=image.resize({width:1900,height:950})[format]({quality:85});
      const resized=await image.toBuffer();
      assert.equal((await sharp(resized).metadata()).width,1900);
      await sharp(resized).toFile(file);
      // Read the rewritten bytes, not the path: libvips caches file-path inputs.
      const after=await sharp(fs.readFileSync(file)).metadata();
      assert.equal(after.width,1900);assert.equal(after.height,950);
    }
  }finally{fs.rmSync(dir,{recursive:true,force:true});}

  // @fastify/busboy exactly as moleculer-web's multipart alias constructs it.
  const web=from('moleculer-web');
  assert.equal(web('@fastify/busboy/package.json').version,'3.2.7');
  const Busboy=web('@fastify/busboy');
  const boundary='paperfixture';
  const parse=body=>new Promise((resolve,reject)=>{
    const busboy=new Busboy({headers:{'content-type':`multipart/form-data; boundary=${boundary}`}});
    const seen={files:[],fields:[]};
    busboy.on('file',(field,file,filename,encoding,mimetype)=>{
      const chunks=[];file.on('data',c=>chunks.push(c));
      file.on('end',()=>seen.files.push({field,filename,mimetype,body:Buffer.concat(chunks).toString()}));
    });
    busboy.on('field',(field,value)=>seen.fields.push([field,value]));
    busboy.on('finish',()=>resolve(seen));
    busboy.on('error',reject);
    Readable.from([Buffer.from(body)]).pipe(busboy);
  });
  const part=(headers,content)=>`--${boundary}\r\n${headers.join('\r\n')}\r\n\r\n${content}\r\n`;
  const seen=await parse(
    part(['Content-Disposition: form-data; name="title"'],'synthetic')+
    part(['Content-Disposition: form-data; name="file"; filename="a.txt"','Content-Type: text/plain'],'fixture body')+
    `--${boundary}--\r\n`);
  assert.deepEqual(seen.fields,[['title','synthetic']]);
  assert.deepEqual(seen.files,[{field:'file',filename:'a.txt',mimetype:'text/plain',body:'fixture body'}]);
  // GHSA-x8mw-p69m-v3mx: a part header named after an Object prototype member must not crash.
  await parse(part(['Content-Disposition: form-data; name="x"','constructor: synthetic','__proto__: synthetic'],'v')+`--${boundary}--\r\n`);

  // juice as email-templates 2 calls it (default export and inlineContent), including an nth selector.
  const templates=from('email-templates');
  assert.equal(templates('juice/package.json').version,'11.1.1');
  const juice=templates('juice');
  assert.equal(typeof juice,'function');
  const html='<table><tr><td>one</td></tr><tr><td>two</td></tr></table>';
  const inlined=juice.inlineContent(html,'tr:nth-child(2) td{color:red} td{padding:1px}',{});
  assert.match(inlined,/<td style="padding: 1px;">one<\/td>/);
  assert.match(inlined,/<td style="padding: 1px; color: red;">two<\/td>/);
  assert.match(juice('<style>p{margin:0}</style><p>hi</p>',{}),/<p style="margin: 0;">hi<\/p>/);

  // minimatch through the archive glob path, which is the only 9.x consumer.
  const archiveGlob=createRequire(from('archiver-utils').resolve('glob'));
  assert.equal(archiveGlob('minimatch/package.json').version,'9.0.9');
  const {minimatch}=archiveGlob('minimatch');
  assert.equal(minimatch('a/b/c.js','**/*.js'),true);
  const started=Date.now();
  assert.equal(minimatch('a'.repeat(30)+'b','*'.repeat(12)+'c'),false);
  assert.ok(Date.now()-started<1000,'repeated wildcard pattern must not backtrack catastrophically');

  console.log('IMAGE_UPLOAD_EMAIL_COMPATIBILITY sharp=0.35.6 busboy=3.2.7 juice=11.1.1 minimatch=9.0.9 vulnerableLocksAbsent=true');
}
main().catch(error=>{console.error(error);process.exitCode=1;});
