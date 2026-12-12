/**
 * Internal, nonactivated fixed-route HTTPS transport. Fixed protocol,
 * signed peers, private interfaces only. No caller-provided URL or retry.
 */
import https from 'node:https';
import tls from 'node:tls';
import { makePrivateResolver } from './hosted-private-resolver.mjs';

const CHANNELS=Object.freeze({
  issuer:Object.freeze({client:'coordinator',server:'issuer',port:3045,
    routes:Object.freeze({issue:'/v1/dataset-claim'})}),
  coordinator:Object.freeze({client:'provider',server:'coordinator',port:3043,
    routes:Object.freeze({reserve:'/v1/reserve',consume:'/v1/consume'})}),
  dataset:Object.freeze({client:'provider',server:'dataset-admin',port:3042,
    routes:Object.freeze({provision:'/v1/provision'})})
});
function channelPolicy(channel,transport,side){
  if(!Object.hasOwn(CHANNELS,channel))throw unavailable();
  const policy=CHANNELS[channel];
  if(transport.role!==policy[side]||
     (channel!=='issuer'&&transport.channel!==channel))throw unavailable();
  return policy;
}
const MAX_BYTES = 4096;
const DEADLINE_MS = 15000;
const MAX_ACTIVE = 4;

function unavailable() {
  const error = new Error('Hosted peer transport unavailable');
  error.code = 'HOSTED_PEER_TRANSPORT_UNAVAILABLE';
  return error;
}
const resolvePrivate = makePrivateResolver({unavailable});
function decode(raw) {
  const value = JSON.parse(raw);
  if (JSON.stringify(value) !== raw) throw unavailable();
  return value;
}
function encode(value) {
  const raw = JSON.stringify(value);
  if (typeof raw !== 'string' || Buffer.byteLength(raw) > MAX_BYTES) throw unavailable();
  return raw;
}
async function readBody(stream) {
  const chunks = [];
  let bytes = 0;
  for await (const chunk of stream) {
    bytes += chunk.length;
    if (bytes > MAX_BYTES) throw unavailable();
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks, bytes);
  const text = raw.toString('utf8');
  if (!Buffer.from(text).equals(raw)) throw unavailable();
  if (!stream.complete) throw unavailable();
  return decode(text);
}
function validHeaders(headers) {
  const length = headers['content-length'];
  return headers['content-type'] === 'application/json' &&
    typeof length === 'string' && /^[1-9][0-9]{0,3}$/.test(length) &&
    Number(length) <= MAX_BYTES && headers['transfer-encoding'] === undefined &&
    headers['content-encoding'] === undefined;
}

// Internal composition. The caller is the isolated issuer factory, not an
// HTTP request. Returns no socket, raw server, private key, or SQL authority.
export async function listenHostedPeer(channel,transport,handlers) {
  const policy=channelPolicy(channel,transport,'server');
  if(!handlers||Object.keys(handlers).length!==Object.keys(policy.routes).length||
     Object.keys(policy.routes).some(k=>!Object.hasOwn(handlers,k)||typeof handlers[k]!=='function'))throw unavailable();
  const routes=new Map(Object.entries(policy.routes).map(([name,route])=>[route,handlers[name]]));
  const port=policy.port;
  transport.assertCurrent();
  const address = await resolvePrivate(transport.domain, true);
  transport.assertCurrent();
  let active = 0;
  const server = https.createServer({
    ...transport.tls, requestCert: true, rejectUnauthorized: true,
    maxHeaderSize: 4096, handshakeTimeout: 5000,
    headersTimeout: 5000, requestTimeout: DEADLINE_MS,
    connectionsCheckingInterval: 1000, keepAliveTimeout: 1000
  }, async (req,res) => {
    if (active >= MAX_ACTIVE) { res.writeHead(503, { connection: 'close' }); res.end(); return; }
    active++;
    const timeout = setTimeout(() => { req.destroy(); res.destroy(); }, DEADLINE_MS);
    try {
      transport.assertCurrent();
      if (!req.socket.authorized) throw unavailable();
      transport.assertPeer(req.socket.getPeerCertificate());
      if (req.method !== 'POST' || !routes.has(req.url) ||
          req.headers.host !== transport.domain + ':' + port || !validHeaders(req.headers)) throw unavailable();
      const request = await readBody(req);
      transport.assertCurrent();
      const response = encode(await routes.get(req.url)(request));
      transport.assertCurrent();
      if (req.destroyed && !req.complete || res.destroyed) throw unavailable();
      res.writeHead(200, { 'content-type':'application/json',
        'content-length':Buffer.byteLength(response), connection:'close', 'cache-control':'no-store' });
      res.end(response);
    } catch {
      if (!res.destroyed && !res.headersSent) {
        res.writeHead(403, { connection:'close', 'cache-control':'no-store' }); res.end();
      } else res.destroy();
    } finally { clearTimeout(timeout); active--; }
  });
  server.maxConnections = 16;
  server.maxRequestsPerSocket = 1;
  server.on('clientError', (_error,socket)=>socket.destroy());
  server.on('tlsClientError', (_error,socket)=>socket.destroy());
  try {
    await new Promise((resolve,reject)=>{
      server.once('error',reject);
      server.listen({host:address,port,exclusive:true},()=>{
        server.removeListener('error',reject); resolve();
      });
    });
    transport.assertCurrent();
  } catch {
    server.closeAllConnections();
    server.close();
    throw unavailable();
  }
  // A later server error is operational failure, not a credential-bearing log.
  server.on('error',()=>{server.closeAllConnections(); server.close();});
  let closing;
  return Object.freeze({ assertCurrent(){
    if(closing||!server.listening)throw unavailable();
    transport.assertCurrent();return true;
  }, close() {
    if (!closing) closing = new Promise((resolve,reject)=>{
      server.closeAllConnections();
      server.close(error=>error && error.code !== 'ERR_SERVER_NOT_RUNNING' ? reject(unavailable()) : resolve());
    });
    return closing;
  } });
}

async function send(transport, address, request, port, route, inFlight, assertOpen) {
  const raw = encode(request);
  return new Promise((resolve,reject)=>{
    let timer, settled = false;
    const done = (error,value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      inFlight.delete(req);
      if (error) reject(unavailable()); else resolve(value);
    };
    const req = https.request({
      ...transport.tls, host:address, servername:transport.peerDomain,
      port,path:route,method:'POST',agent:false,maxHeaderSize:4096,
      checkServerIdentity(_host,certificate) {
        const hostnameError = tls.checkServerIdentity(transport.peerDomain,certificate);
        if (hostnameError) return hostnameError;
        try { transport.assertCurrent(); transport.assertPeer(certificate); } catch { return unavailable(); }
        return undefined;
      },
      headers:{host:transport.peerDomain+':'+port,'content-type':'application/json',
        'content-length':Buffer.byteLength(raw),connection:'close'}
    },async res=>{
      try {
        if (!res.socket.authorized || res.statusCode !== 200 || !validHeaders(res.headers)) throw unavailable();
        transport.assertPeer(res.socket.getPeerCertificate());
        const value = await readBody(res);
        transport.assertCurrent();
        assertOpen();
        done(null,value);
      } catch { res.destroy(); done(unavailable()); }
    });
    inFlight.add(req);
    req.once('error',error=>done(error));
    timer = setTimeout(()=>{req.destroy(unavailable());done(unavailable());},DEADLINE_MS);
    // Never send the authenticated envelope before the exact pinned peer
    // and the current role authorization have both been rechecked.
    req.once('socket',socket=>socket.once('secureConnect',()=>{
      try {
        if(settled||req.destroyed||socket.destroyed||!socket.authorized)throw unavailable();
        transport.assertPeer(socket.getPeerCertificate());
        transport.assertCurrent();
        assertOpen();
        req.end(raw);
      }catch{req.destroy();done(unavailable());}
    }));
  });
}

// Channel and operation are fixed internal names, not URLs or ports.
// The signed channel loader must supply the exact role/peer snapshot.
export function makeHostedPeerClient(channel,transport){
  const policy=channelPolicy(channel,transport,'client');
  transport.assertCurrent();
  const inFlight=new Set();
  let closed=false,active=0;
  const assertOpen=()=>{if(closed)throw unavailable();};
  return Object.freeze({
    async request(operation,envelope){
      if(closed||active>=MAX_ACTIVE||!Object.hasOwn(policy.routes,operation))throw unavailable();
      active++;
      try{
        // Snapshot the already encoded request before DNS or another await.
        const message=decode(encode(envelope));
        transport.assertCurrent();
        const address=await resolvePrivate(transport.peerDomain);
        transport.assertCurrent();assertOpen();
        const result=await send(transport,address,message,policy.port,policy.routes[operation],inFlight,assertOpen);
        transport.assertCurrent();assertOpen();
        return result;
      }catch{throw unavailable();}
      finally{active--;}
    },
    close(){
      closed=true;
      for(const req of inFlight)req.destroy(unavailable());
    }
  });
}
