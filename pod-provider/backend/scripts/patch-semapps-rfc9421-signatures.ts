'use strict';

// SemApps 1.3.6 checks only draft-cavage HTTP signatures (the `Signature: keyId=...,signature=...` header).
// RFC 9421 HTTP Message Signatures carry a `Signature-Input` header and a `Signature: label=:...:` header
// instead; Mastodon validates them since 4.5 and 4.7 sends them when a cavage signature is refused, and
// Fedify-based servers try them first. Such a request could never be verified, so a delivery signed that way
// was refused with 401.
//
// With this patch (default ON, kill switch ACTIVITYPODS_RFC9421_SIGNATURES=false) signature.verifyHttpSignature
// also verifies RFC 9421 signatures, with the same key lookup and signer checks as a cavage one (the keyid
// parameter is the keyId), under the rules Mastodon applies:
//
//  - exactly one signature, with `keyid` and `created` parameters; `created` within 5 minutes of now (the
//    clock skew a cavage Date header is allowed) and `expires`, when given, not passed;
//  - `@method` and `@target-uri` covered, and `content-digest` too on a request with a body;
//  - rsa-v1_5-sha256 (the algorithm Mastodon signs with, assumed when `alg` is absent and the key is RSA) or
//    rsa-pss-sha512 with an RSA key, or ed25519 (assumed when `alg` is absent and the key is Ed25519) with
//    an Ed25519 Multikey (FEP-521a, as Mastodon 4.7 publishes); any other algorithm, a component with
//    parameters (`;sf`, `;key`, `;req`, ...) or a derived component this verifier doesn't know is refused
//    rather than guessed at.
//
// signature.verifyDigest also checks a `Content-Digest` header (RFC 9530, sha-256 or sha-512) against the
// exact body received, as it already checks `Digest`, so the digest an RFC 9421 signature covers is the body's.

import type { SemappsDistPatch } from './lib/semapps-dist-patch-types.ts';

const fs: typeof import('fs') = require('fs');
const { SEMAPPS_VERSION, assertModuleSyntax, countOccurrences, locatePinnedFile, writeIfChanged } =
  require('./lib/semapps-dist-patch.ts') as SemappsDistPatch;

const LABEL = '[ActivityPods RFC 9421 signatures]';
const PACKAGE = '@semapps/crypto';
const SIGNATURE_PATH = 'signature/http-signatures.js';
const MARKER = 'ACTIVITYPODS_RFC9421_SIGNATURES_V1';
const ENV = 'ACTIVITYPODS_RFC9421_SIGNATURES';

const HELPER_BEFORE = `const { parseRequest, verifySignature } = httpSignature;`;
const HELPER_AFTER = `// ${MARKER}: RFC 9421 HTTP Message Signatures, verified under the rules Mastodon applies.
// parseRequest and verifySignature below hand an RFC 9421 request to this code, anything else to http-signature.
import { createPublicKey as rfc9421CreatePublicKey, verify as rfc9421Verify, constants as rfc9421Constants } from 'crypto';
const { parseRequest: cavageParseRequest, verifySignature: cavageVerifySignature } = httpSignature;
const RFC9421_CLOCK_SKEW_SECONDS = 300;
const RFC9421_BODYLESS_METHODS = new Set(['GET', 'HEAD']);
const rfc9421Enabled = () => process.env.${ENV} !== 'false';
function rfc9421Header(headers, name) {
    for (const key of Object.keys(headers || {})) {
        if (key.toLowerCase() !== name)
            continue;
        const value = headers[key];
        return Array.isArray(value) ? value.join(', ') : value;
    }
    return undefined;
}
// RFC 8941 structured field dictionaries, as far as message signatures and digests use them. Each member keeps
// the exact text of its value, which is what "@signature-params" signs.
function rfc9421Dictionary(input) {
    if (typeof input !== 'string' || input.length > 8192)
        throw new Error('Malformed structured field');
    let i = 0;
    const fail = () => {
        throw new Error('Malformed structured field');
    };
    const skip = (chars) => {
        while (i < input.length && chars.includes(input[i]))
            i++;
    };
    const key = () => {
        const match = /^[a-z*][a-z0-9_\\-.*]*/u.exec(input.slice(i));
        if (!match)
            fail();
        i += match[0].length;
        return match[0];
    };
    const bareItem = () => {
        const c = input[i];
        if (c === '"') {
            i++;
            let out = '';
            for (;;) {
                const ch = input[i++];
                if (ch === undefined)
                    fail();
                if (ch === '\\\\') {
                    const next = input[i++];
                    if (next !== '"' && next !== '\\\\')
                        fail();
                    out += next;
                }
                else if (ch === '"')
                    return out;
                else if (ch < ' ' || ch > '~')
                    fail();
                else
                    out += ch;
            }
        }
        if (c === ':') {
            const end = input.indexOf(':', i + 1);
            if (end < 0)
                fail();
            const encoded = input.slice(i + 1, end);
            if (!/^[A-Za-z0-9+/]*={0,2}$/u.test(encoded))
                fail();
            i = end + 1;
            return { bytes: Buffer.from(encoded, 'base64') };
        }
        if (c === '?') {
            const flag = input[i + 1];
            if (flag !== '0' && flag !== '1')
                fail();
            i += 2;
            return flag === '1';
        }
        const number = /^-?[0-9]{1,15}(?:\\.[0-9]{1,3})?/u.exec(input.slice(i));
        if (number) {
            i += number[0].length;
            return Number(number[0]);
        }
        const token = /^[A-Za-z*][!#$%&'*+\\-.^_\`|~0-9A-Za-z:/]*/u.exec(input.slice(i));
        if (token) {
            i += token[0].length;
            return { token: token[0] };
        }
        return fail();
    };
    const parameters = () => {
        const out = Object.create(null);
        while (input[i] === ';') {
            i++;
            skip(' ');
            const name = key();
            let value = true;
            if (input[i] === '=') {
                i++;
                value = bareItem();
            }
            // A repeated parameter is refused rather than silently overwritten.
            if (name in out)
                fail();
            out[name] = value;
        }
        return out;
    };
    const item = () => ({ value: bareItem(), params: parameters() });
    const members = new Map();
    skip(' ');
    while (i < input.length) {
        const name = key();
        if (members.has(name))
            fail();
        const start = i + 1;
        let member;
        if (input[i] !== '=') {
            member = { value: true, params: parameters(), raw: '' };
        }
        else {
            i++;
            if (input[i] === '(') {
                i++;
                const list = [];
                for (;;) {
                    skip(' ');
                    if (input[i] === ')') {
                        i++;
                        break;
                    }
                    list.push(item());
                    if (input[i] !== ' ' && input[i] !== ')')
                        fail();
                }
                member = { value: list, params: parameters() };
            }
            else {
                member = item();
            }
            member.raw = input.slice(start, i);
        }
        members.set(name, member);
        skip(' \\t');
        if (i >= input.length)
            break;
        if (input[i] !== ',')
            fail();
        i++;
        skip(' \\t');
        if (i >= input.length)
            fail();
    }
    return members;
}
function rfc9421TargetUri(url, path, headers) {
    if (url) {
        const target = new URL(url);
        return path ? new URL(path, target.origin) : target;
    }
    const host = rfc9421Header(headers, 'host');
    if (typeof host !== 'string' || !host)
        throw new Error('No host to build @target-uri from');
    const forwarded = String(rfc9421Header(headers, 'x-forwarded-proto') || 'https').split(',')[0].trim().toLowerCase();
    const scheme = forwarded === 'http' ? 'http' : 'https';
    return new URL(\`\${scheme}://\${host}\${path || '/'}\`);
}
function parseRfc9421Signature({ url, path, method, headers }) {
    const inputs = rfc9421Dictionary(rfc9421Header(headers, 'signature-input'));
    const signatures = rfc9421Dictionary(rfc9421Header(headers, 'signature'));
    if (inputs.size !== 1 || signatures.size !== 1)
        throw new Error('Exactly one RFC 9421 signature is supported');
    const [[label, input]] = inputs;
    const signature = signatures.get(label);
    if (!signature || !signature.value || !Buffer.isBuffer(signature.value.bytes) || signature.value.bytes.length === 0)
        throw new Error('No signature for the signature input');
    if (!Array.isArray(input.value))
        throw new Error('The signature input is not a list of components');
    const { keyid, created, expires, alg } = input.params;
    if (typeof keyid !== 'string' || !keyid)
        throw new Error('The signature has no keyid');
    const now = Date.now() / 1000;
    if (!Number.isInteger(created) || Math.abs(now - created) > RFC9421_CLOCK_SKEW_SECONDS)
        throw new Error('The signature has no created time, or it is out of range');
    if (expires !== undefined && (!Number.isInteger(expires) || expires < now - RFC9421_CLOCK_SKEW_SECONDS))
        throw new Error('The signature has expired');
    if (alg !== undefined && alg !== 'rsa-v1_5-sha256' && alg !== 'rsa-pss-sha512' && alg !== 'ed25519')
        throw new Error('Unsupported RFC 9421 algorithm');
    const requestMethod = String(method || '').toUpperCase();
    const target = rfc9421TargetUri(url, path, headers);
    const covered = new Set();
    const lines = [];
    for (const component of input.value) {
        const name = component.value;
        if (typeof name !== 'string' || Object.keys(component.params).length > 0 || covered.has(name))
            throw new Error('Unsupported or repeated signature component');
        covered.add(name);
        let value;
        switch (name) {
            case '@method':
                value = requestMethod;
                break;
            case '@target-uri':
                value = target.href;
                break;
            case '@authority':
                value = target.host;
                break;
            case '@scheme':
                value = target.protocol.slice(0, -1);
                break;
            case '@request-target':
                value = target.pathname + target.search;
                break;
            case '@path':
                value = target.pathname;
                break;
            case '@query':
                value = target.search || '?';
                break;
            default: {
                if (name.startsWith('@') || name !== name.toLowerCase())
                    throw new Error('Unsupported signature component');
                const header = rfc9421Header(headers, name);
                if (header === undefined)
                    throw new Error('A signed header is missing');
                value = String(header).trim();
            }
        }
        if (/[\\r\\n]/u.test(value))
            throw new Error('A signed component has a line break');
        lines.push(\`"\${name}": \${value}\`);
    }
    if (!covered.has('@method') || !covered.has('@target-uri'))
        throw new Error('@method and @target-uri must be signed');
    if (!RFC9421_BODYLESS_METHODS.has(requestMethod) && !covered.has('content-digest'))
        throw new Error('content-digest must be signed on a request with a body');
    lines.push(\`"@signature-params": \${input.raw}\`);
    return {
        rfc9421: true,
        params: { keyId: keyid },
        // With no alg, the key decides: Mastodon's RSA key means rsa-v1_5-sha256, an Ed25519 key means ed25519.
        algorithm: alg,
        signatureBase: lines.join('\\n'),
        signature: signature.value.bytes
    };
}
function verifyRfc9421Signature(parsedSignature, publicKeyPem) {
    const key = rfc9421CreatePublicKey(publicKeyPem);
    const data = Buffer.from(parsedSignature.signatureBase, 'utf8');
    const algorithm = parsedSignature.algorithm;
    if (key.asymmetricKeyType === 'ed25519') {
        if (algorithm !== undefined && algorithm !== 'ed25519')
            return false;
        return parsedSignature.signature.length === 64 && rfc9421Verify(null, data, key, parsedSignature.signature);
    }
    if (key.asymmetricKeyType !== 'rsa' || algorithm === 'ed25519')
        return false;
    if (algorithm === 'rsa-pss-sha512')
        return rfc9421Verify('sha512', data, { key, padding: rfc9421Constants.RSA_PKCS1_PSS_PADDING, saltLength: 64 }, parsedSignature.signature);
    return rfc9421Verify('sha256', data, { key, padding: rfc9421Constants.RSA_PKCS1_PADDING }, parsedSignature.signature);
}
// RFC 9530 Content-Digest: every sha-256 or sha-512 digest it carries must be the body's; one it can't check
// (another algorithm) neither passes nor fails it, but at least one must be checked.
function rfc9421ContentDigestMatches(body, header) {
    let digests;
    try {
        digests = rfc9421Dictionary(header);
    }
    catch (e) {
        return false;
    }
    let checked = 0;
    for (const [algorithm, member] of digests) {
        const hash = algorithm === 'sha-256' ? 'sha256' : algorithm === 'sha-512' ? 'sha512' : null;
        if (!hash)
            continue;
        if (!member.value || !Buffer.isBuffer(member.value.bytes))
            return false;
        if (!createHash(hash).update(body === undefined || body === null ? '' : body).digest().equals(member.value.bytes))
            return false;
        checked++;
    }
    return checked > 0;
}
// verifyHttpSignature records its request URL here just before it parses; no await falls in between.
let rfc9421PendingRequest;
function parseRequest(options) {
    const pending = rfc9421PendingRequest;
    rfc9421PendingRequest = undefined;
    if (!rfc9421Enabled() || rfc9421Header(options.headers, 'signature-input') === undefined)
        return cavageParseRequest(options);
    return parseRfc9421Signature({
        url: pending ? pending.url : undefined,
        path: pending ? pending.path : options.url,
        method: options.method,
        headers: options.headers
    });
}
function verifySignature(parsedSignature, publicKeyPem) {
    return parsedSignature && parsedSignature.rfc9421
        ? verifyRfc9421Signature(parsedSignature, publicKeyPem)
        : cavageVerifySignature(parsedSignature, publicKeyPem);
}`;

const DIGEST_BEFORE = `                const { body, headers } = ctx.params;
                return headers.digest ? this.buildDigest(body) === headers.digest : true;`;
const DIGEST_AFTER = `                const { body, headers } = ctx.params;
                // ${MARKER}: a Content-Digest header must be the body's too.
                const contentDigest = rfc9421Enabled() ? rfc9421Header(headers, 'content-digest') : undefined;
                if (contentDigest !== undefined && !rfc9421ContentDigestMatches(body, contentDigest))
                    return false;
                return headers.digest ? this.buildDigest(body) === headers.digest : true;`;

const PARSE_BEFORE = `                const { url, path, method, headers } = ctx.params;`;
const PARSE_AFTER = `                const { url, path, method, headers } = ctx.params;
                rfc9421PendingRequest = { url, path }; // ${MARKER}`;

const REPLACEMENTS: [before: string, after: string][] = [
  [HELPER_BEFORE, HELPER_AFTER],
  [DIGEST_BEFORE, DIGEST_AFTER],
  [PARSE_BEFORE, PARSE_AFTER]
];

function patchSignature(source: string) {
  if (source.includes(MARKER)) {
    if (!REPLACEMENTS.every(([, after]) => countOccurrences(source, after) === 1)) {
      throw new Error(`${LABEL} ${PACKAGE} ${SIGNATURE_PATH} has drifted from the ${MARKER} patch`);
    }
    return { source, changed: false };
  }
  let patched = source;
  for (const [before, after] of REPLACEMENTS) {
    if (countOccurrences(patched, before) !== 1) {
      throw new Error(`${LABEL} ${PACKAGE} ${SIGNATURE_PATH} does not match ${SEMAPPS_VERSION}; refusing to patch`);
    }
    patched = patched.replace(before, () => after);
  }
  assertModuleSyntax(patched, LABEL);
  return { source: patched, changed: true };
}

function applyPatch() {
  const { file } = locatePinnedFile(PACKAGE, SIGNATURE_PATH, { label: LABEL, expectedVersion: SEMAPPS_VERSION });
  const original = fs.readFileSync(file, 'utf8');
  const result = patchSignature(original);
  writeIfChanged(file, original, result.source);
  process.stdout.write(
    `[ActivityPods] ${result.changed ? 'patched' : 'verified'} RFC 9421 HTTP message signatures (default ON, ${ENV}=false opts out)\n`
  );
  return { file, changed: result.changed };
}

if (require.main === module) applyPatch();

module.exports = { PACKAGE, MARKER, ENV, SIGNATURE_PATH, REPLACEMENTS, patchSignature, applyPatch };
