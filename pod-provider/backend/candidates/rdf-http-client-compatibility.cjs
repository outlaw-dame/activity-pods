'use strict';
// Exercise both real RDF HTTP client lines, using synthetic loopback data.
// No production credentials, remote fetches, or network retries.
const assert = require('node:assert/strict');
const http = require('node:http');
const { createRequire } = require('node:module');
const { pathToFileURL } = require('node:url');
const from = name => createRequire(require.resolve(name));
async function main() {
  const clients = [from('@rdfjs/serializer-jsonld-ext'), from('@digitalbazaar/vc')];
  const server = http.createServer((req,res) => {
    if (req.method !== 'GET' || req.url !== '/fixture') { res.writeHead(404); res.end(); return; }
    res.writeHead(200, {'content-type':'application/json'});
    res.end(JSON.stringify({ok:true,fixture:'rdf-http-client'}));
  });
  await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve)});
  try {
    for (const resolve of clients) {
      const entry = resolve.resolve('@digitalbazaar/http-client');
      const own = createRequire(entry);
      assert.equal(own('undici/package.json').version,'6.29.1');
      const {httpClient} = await import(pathToFileURL(entry).href);
      assert.equal(typeof httpClient.get,'function');
      const response = await httpClient.get('http://127.0.0.1:'+server.address().port+'/fixture',{timeout:3000});
      // Both client versions expose the parsed JSON in .data when JSON content is returned.
      const data = response.data ?? await response.json();
      assert.deepEqual(data,{ok:true,fixture:'rdf-http-client'});
    }
  } finally {
    server.closeAllConnections();
    await new Promise(resolve=>server.close(resolve));
  }
  console.log('RDF_HTTP_CLIENT_COMPATIBILITY undici=6.29.1 actualLoopback=true');
}
main().catch(error=>{console.error(error?.code||error?.name||'RDF_HTTP_CLIENT_COMPATIBILITY_FAILED');process.exitCode=1});
