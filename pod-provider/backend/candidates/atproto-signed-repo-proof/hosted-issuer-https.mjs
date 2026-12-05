/**
 * Internal, nonactivated coordinator/issuer HTTPS transport. Fixed protocol,
 * signed peers, private interfaces only. No caller-provided URL or retry.
 */
import https from 'node:https';
import tls from 'node:tls';
import net from 'node:net';
import os from 'node:os';
import dns from 'node:dns/promises';
import configLoader from '../../utils/paper-hosted-helper-config.js';
import transportLoader from '../../utils/paper-hosted-helper-transport.js';
import { createHostedIssuerRequest, verifyHostedIssuerResponse } from './hosted-claim-issuer-protocol.mjs';

const PORT = 3045;
const ROUTE = '/v1/dataset-claim';
const MAX_BYTES = 4096;
const DEADLINE_MS = 15000;
const MAX_ACTIVE = 4;

function unavailable() {
  const error = new Error('Hosted issuer transport unavailable');
  error.code = 'HOSTED_ISSUER_TRANSPORT_UNAVAILABLE';
  return error;
}
function privateAddress(address) {
  if (net.isIPv6(address)) return /^f[cd][a-f0-9]{2}:/i.test(address);
  if (!net.isIPv4(address)) return false;
  const [a,b] = address.split('.').map(Number);
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}
async function resolvePrivate(domain, local = false) {
  const records = await dns.lookup(domain, { all: true });
  if (!records.length || records.some(r => !privateAddress(r.address))) throw unavailable();
  // A service may advertise multiple private addresses. Bind only a local
  // private interface, never wildcard, localhost, or a public address.
  const interfaces = new Set(Object.values(os.networkInterfaces()).flat()
    .filter(x => x && !x.internal).map(x => x.address));
  const selected = local ? records.find(r => interfaces.has(r.address)) : records[0];
  if (!selected) throw unavailable();
  return selected.address;
}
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
export async function listenHostedIssuer(transport, authority) {
  if (transport.role !== 'issuer') throw unavailable();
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
    const timeout = setTimeout(() => req.destroy(), DEADLINE_MS);
    try {
      transport.assertCurrent();
      if (!req.socket.authorized) throw unavailable();
      transport.assertPeer(req.socket.getPeerCertificate());
      if (req.method !== 'POST' || req.url !== ROUTE ||
          req.headers.host !== transport.domain + ':' + PORT || !validHeaders(req.headers)) throw unavailable();
      const request = await readBody(req);
      transport.assertCurrent();
      const response = encode(await authority.handleRequest(request));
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
      server.listen({host:address,port:PORT,exclusive:true},()=>{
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
  return Object.freeze({ close() {
    if (!closing) closing = new Promise((resolve,reject)=>{
      server.closeAllConnections();
      server.close(error=>error && error.code !== 'ERR_SERVER_NOT_RUNNING' ? reject(unavailable()) : resolve());
    });
    return closing;
  } });
}

async function send(transport, address, request) {
  const raw = encode(request);
  return new Promise((resolve,reject)=>{
    let timer;
    const done = (error,value) => {
      clearTimeout(timer);
      if (error) reject(unavailable()); else resolve(value);
    };
    const req = https.request({
      ...transport.tls, host:address, servername:transport.peerDomain,
      port:PORT,path:ROUTE,method:'POST',agent:false,maxHeaderSize:4096,
      checkServerIdentity(_host,certificate) {
        const hostnameError = tls.checkServerIdentity(transport.peerDomain,certificate);
        if (hostnameError) return hostnameError;
        try { transport.assertPeer(certificate); } catch { return unavailable(); }
        return undefined;
      },
      headers:{host:transport.peerDomain+':'+PORT,'content-type':'application/json',
        'content-length':Buffer.byteLength(raw),connection:'close'}
    },async res=>{
      try {
        if (!res.socket.authorized || res.statusCode !== 200 || !validHeaders(res.headers)) throw unavailable();
        transport.assertPeer(res.socket.getPeerCertificate());
        done(null,await readBody(res));
      } catch { res.destroy(); done(unavailable()); }
    });
    req.once('error',error=>done(error));
    timer = setTimeout(()=>req.destroy(unavailable()),DEADLINE_MS);
    req.end(raw);
  });
}

// Only the coordinator's signed role can make an issuer request. No arbitrary
// destinations, redirects, caller-provided MAC key, or automatic retries.
export function openHostedIssuerClient() {
  const config = configLoader.loadHostedHelperConfig('coordinator');
  return makeHostedIssuerClient(config);
}

// Service-local composition with one verified configuration snapshot.
export function makeHostedIssuerClient(config, transport = transportLoader.loadHostedHelperTransport(config)) {
  if (config.authorization.role !== 'coordinator' || transport.role !== 'coordinator') throw unavailable();
  config.assertCurrent();
  transport.assertCurrent();
  let active = 0;
  let closed = false;
  return Object.freeze({
    async issue(fence,dataset) {
      if (closed || active >= MAX_ACTIVE) throw unavailable();
      active++;
      try {
        transport.assertCurrent();
        const address = await resolvePrivate(transport.peerDomain);
        transport.assertCurrent();
        if (closed) throw unavailable();
        const request = createHostedIssuerRequest({
          fence,dataset,secret:config.credentials.issuerMacKey
        });
        const response = await send(transport,address,request);
        transport.assertCurrent();
        if (closed) throw unavailable();
        return verifyHostedIssuerResponse({request,response,
          secret:config.credentials.issuerMacKey,publicKey:config.credentials.claimIssuerPublicKey,
          providerOrigin:config.authorization.origins.provider});
      } catch { throw unavailable(); }
      finally { active--; }
    },
    close() { closed = true; }
  });
}
