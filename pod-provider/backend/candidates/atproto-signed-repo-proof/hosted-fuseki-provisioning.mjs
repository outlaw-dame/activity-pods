/**
 * Nonactivated hosted dataset provisioning candidate. The existing SQL
 * claim is the durable one-dispatch fence; a storage response is never
 * account completion evidence. No arbitrary URLs, SPARQL or credentials
 * are accepted from the caller.
 */
import https from 'node:https';
import net from 'node:net';
import dns from 'node:dns/promises';
import { setTimeout as sleep } from 'node:timers/promises';
import { randomInt } from 'node:crypto';
import { verifyScopedDatasetClaim } from './dataset-claim-codec.mjs';

const DATASET = /^claimtest-[a-z0-9]{8,24}$/u;
const MAX_BODY = 16384;
const MAX_ACTIVE = 4;
const REQUEST_MS = 6000;

function refused() {
  const error = new Error('Hosted dataset provisioning requires reconciliation');
  error.code = 'HOSTED_DATASET_RECONCILIATION_REQUIRED';
  return error;
}

export function isPrivateFusekiAddress(address) {
  if (net.isIPv6(address)) return /^f[cd][0-9a-f]{2}:/i.test(address);
  if (!net.isIPv4(address)) return false;
  const [a,b] = address.split('.').map(Number);
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}

// Bound both caller wait and unresolved OS DNS work. A timed-out lookup
// keeps its slot until it actually settles; no unbounded queued lookups.
function privateResolver(lookup) {
  let pending = 0;
  return async domain => {
    if (pending >= MAX_ACTIVE) throw refused();
    pending++;
    let timer;
    try {
      const work = Promise.resolve().then(() => lookup(domain, { all: true }))
        .finally(() => { pending--; });
      const records = await Promise.race([work, new Promise((_,reject) => {
        timer = setTimeout(() => reject(refused()), 1500);
      })]);
      if (!Array.isArray(records) || !records.length || records.length > 32 ||
          records.some(r => !isPrivateFusekiAddress(r.address))) throw refused();
      return records[0].address;
    } finally { clearTimeout(timer); }
  };
}

// Internal test seam: production composition supplies only the signed
// configuration, pinned TLS loader and default OS resolver.
export function makeHostedFusekiRequest({ config, transport, lookup = dns.lookup }) {
  const resolve = privateResolver(lookup);
  const { fusekiAdminUsername, fusekiAdminPassword } = config.credentials;
  const authorization = 'Basic ' + Buffer.from(fusekiAdminUsername + ':' + fusekiAdminPassword).toString('base64');
  return async function request({ dataset, assembler, assertClaimCurrent }) {
    if (!DATASET.test(dataset) || typeof assertClaimCurrent !== 'function' ||
        (assembler !== undefined && (typeof assembler !== 'string' ||
          Buffer.byteLength(assembler) > MAX_BODY))) throw refused();
    transport.assertCurrent();
    const address = await resolve(transport.domain);
    transport.assertCurrent();
    const write = assembler !== undefined;
    return new Promise((resolveRequest,reject) => {
      let timer, settled = false;
      const finish = (error,value) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (error) reject(refused()); else resolveRequest(value);
      };
      const req = https.request({
        ...transport.tls, host:address, port:transport.port, agent:false,
        path: write ? '/$/datasets' : '/$/datasets/' + dataset,
        method: write ? 'POST' : 'GET', maxHeaderSize:8192,
        headers: {
          host:transport.domain + ':' + transport.port, authorization,
          accept:'application/json', 'accept-encoding':'identity',
          'cache-control':'no-store', connection:'close',
          ...(write ? {'content-type':'text/turtle','content-length':Buffer.byteLength(assembler)} : {})
        }
      }, async res => {
        try {
          if (!res.socket.authorized) throw refused();
          transport.assertPeer(res.socket.getPeerCertificate());
          if (res.headers['content-encoding'] && res.headers['content-encoding'] !== 'identity') throw refused();
          let total = 0;
          const chunks = [];
          for await (const chunk of res) {
            total += chunk.length;
            if (total > MAX_BODY) throw refused();
            chunks.push(chunk);
          }
          if (!res.complete) throw refused();
          transport.assertCurrent();
          await assertClaimCurrent();
          transport.assertCurrent();
          if (settled) throw refused();
          const status = res.statusCode;
          if (write) {
            if (![200,201,204].includes(status)) throw refused();
            finish(null,'acknowledged');
          } else if (status === 404) {
            finish(null,'not_found');
          } else if ([429,502,503,504].includes(status)) {
            finish(null,'read_retryable');
          } else {
            if (status !== 200 || !/^application\/json(?:\s*;|$)/i.test(res.headers['content-type'] || '')) throw refused();
            const raw = Buffer.concat(chunks,total);
            const text = raw.toString('utf8');
            if (!Buffer.from(text).equals(raw)) throw refused();
            const value = JSON.parse(text);
            if (!value || value['ds.name'] !== '/' + dataset ||
                typeof value['ds.state'] !== 'boolean' || !Array.isArray(value['ds.services'])) throw refused();
            finish(null,value['ds.state'] ? 'present_active' : 'present_inactive');
          }
        } catch { res.destroy(); finish(refused()); }
      });
      req.once('error', () => finish(refused()));
      timer = setTimeout(() => { req.destroy(); finish(refused()); },REQUEST_MS);
      req.once('socket', socket => {
        socket.once('secureConnect', async () => {
          try {
            if (!socket.authorized) throw refused();
            transport.assertPeer(socket.getPeerCertificate());
            transport.assertCurrent();
            await assertClaimCurrent();
            transport.assertCurrent();
            if (settled || req.destroyed || socket.destroyed) throw refused();
            // Do not send headers or body before the pinned TLS handshake
            // and latest SQL scope check. No automatic retry or redirect.
            req.end(write ? assembler : undefined);
          } catch { req.destroy(); finish(refused()); }
        });
      });
    });
  };
}

// Pure orchestration seam for regression tests. Production callers receive
// only provision(ticket) and close(), never the underlying storage client.
export function makeHostedDatasetProvisioner({ config, authority, request, template, closeAuthority }) {
  if (typeof template !== 'string' || !template.includes('{dataset}') ||
      Buffer.byteLength(template) > MAX_BODY) throw refused();
  let active = 0, closed = false;
  const verify = ticket => {
    if (closed) throw refused();
    config.assertCurrent();
    const proof = verifyScopedDatasetClaim(ticket,config.credentials.claimIssuerPublicKey,
      config.authorization.origins.provider);
    if (ticket.claim.nonce !== proof.reservationId ||
        ticket.claim.expiresAtMs > config.authorization.expiresAt * 1000) throw refused();
    return proof;
  };
  return Object.freeze({
    async provision(input) {
      if (closed || active >= MAX_ACTIVE) throw refused();
      active++;
      try {
        const proof = verify(input);
        // Snapshot primitive, verified ticket fields before any await.
        const ticket = Object.freeze({ claim:Object.freeze({...input.claim}),signature:input.signature });
        verify(ticket);
        const assertClaimCurrent = async () => {
          verify(ticket);
          if (await authority.assertClaimCurrent(ticket) !== true) throw refused();
          verify(ticket);
        };
        const observe = async () => {
          for (let attempt=0; attempt<3; attempt++) {
            await assertClaimCurrent();
            const observed = await request({dataset:proof.dataset,assertClaimCurrent});
            await assertClaimCurrent();
            if (observed !== 'read_retryable') return observed;
            if (attempt < 2) await sleep(randomInt(0,100 * (2 ** attempt) + 1));
          }
          throw refused();
        };
        const admission = await authority.consume(ticket);
        await assertClaimCurrent();
        if (!['admitted','reconcile_required'].includes(admission)) throw refused();
        const before = await observe();
        // An existing pending row or existing dataset is never authority
        // to issue another create, regardless of current GET status.
        if (admission !== 'admitted' || before !== 'not_found') {
          return Object.freeze({outcome:'reconcile_required',observation:before});
        }
        await assertClaimCurrent();
        // Even a lost POST response must retain the durable pending row.
        // A subsequent request can observe but must never redispatch.
        const result = await request({dataset:proof.dataset,
          assembler:template.replaceAll('{dataset}',proof.dataset),assertClaimCurrent});
        if (result !== 'acknowledged') throw refused();
        await assertClaimCurrent();
        const after = await observe();
        return Object.freeze({outcome:'reconcile_required',observation:after});
      } catch { throw refused(); }
      finally { active--; }
    },
    async close() {
      if (!closed) { closed = true; await closeAuthority(); }
    }
  });
}
