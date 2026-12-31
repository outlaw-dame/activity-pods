// SemApps 1.3.6 refuses a request (400 ACCEPT_NOT_SUPPORTED) whose Accept header names only
// `application/ld+json; profile="https://www.w3.org/ns/activitystreams"`, the type the ActivityPub specification says a
// client MUST ask for. The negotiator matches parameters too, and SemApps offers its types without any. Mitra asks
// that way: it could read no account or post here, so it could not check our signatures and refused every follow.
//
// With this patch (default ON, kill switch APDM_ACCEPT_PARAMS=false) the parameters of the types asked for are left
// out before negotiating, except q, which says what is preferred. meta.originalHeaders keeps the header as it was sent.
// The Content-Type of a request is handled by patch-semapps-middlewares-content-type-params.js.
import fs from 'node:fs';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';

const require = createRequire(import.meta.url);
const { SEMAPPS_VERSION, assertModuleSyntax, countOccurrences, locatePinnedFile, writeIfChanged } =
  require('./lib/semapps-dist-patch.js') as {
    SEMAPPS_VERSION: string;
    assertModuleSyntax: (source: string, label: string) => void;
    countOccurrences: (source: string, part: string) => number;
    locatePinnedFile: (name: string, file: string, options: { label: string }) => { file: string };
    writeIfChanged: (file: string, before: string, after: string) => void;
  };

const LABEL = '[APDM]';
const PACKAGE = '@semapps/middlewares';
const VERSION = SEMAPPS_VERSION;
const MARKER = 'APDM_ACCEPT_WITHOUT_PARAMS_V1';
export const ENV = 'APDM_ACCEPT_PARAMS';
const INDEX_PATH = 'dist/index.js';

const HELPER_BEFORE = `const negotiateAccept = (req, res, next) => {`;
const HELPER_AFTER = `// ${MARKER}: the types asked for are matched without their parameters (profile, charset), q aside.
const apdmAcceptedTypes = (accept) => process.env.${ENV} !== 'false' && typeof accept === 'string'
    ? accept.replace(/;\\s*([^\\s;,="]+)\\s*=\\s*(?:"(?:[^"\\\\]|\\\\.)*"|[^\\s;,"]*)/g, (param, name) => (name.toLowerCase() === 'q' ? param : ''))
    : accept;
const negotiateAccept = (req, res, next) => {`;

export const NEGOTIATE_BEFORE = `            req.$ctx.meta.headers.accept = negotiateTypeMime(req.$ctx.meta.headers.accept);`;
export const NEGOTIATE_AFTER = `            req.$ctx.meta.headers.accept = negotiateTypeMime(apdmAcceptedTypes(req.$ctx.meta.headers.accept)); // ${MARKER}`;

const REPLACEMENTS: [string, string][] = [
  [HELPER_BEFORE, HELPER_AFTER],
  [NEGOTIATE_BEFORE, NEGOTIATE_AFTER]
];

export function patchIndex(source: string): { source: string; changed: boolean } {
  if (source.includes(MARKER)) {
    if (countOccurrences(source, MARKER) !== 2 || !REPLACEMENTS.every(([, after]) => source.includes(after))) {
      throw new Error(`${LABEL} ${PACKAGE} ${INDEX_PATH} has drifted from the ${MARKER} patch`);
    }
    return { source, changed: false };
  }
  let patched = source;
  for (const [before, after] of REPLACEMENTS) {
    if (countOccurrences(patched, before) !== 1) {
      throw new Error(`${LABEL} ${PACKAGE} ${INDEX_PATH} does not match ${VERSION}; refusing to patch`);
    }
    // As a function: the replacement holds $ signs.
    patched = patched.replace(before, () => after);
  }
  assertModuleSyntax(patched, LABEL);
  return { source: patched, changed: true };
}

export function applyPatch(): void {
  const { file } = locatePinnedFile(PACKAGE, INDEX_PATH.replace(/^dist\//u, ''), { label: LABEL });
  const original = fs.readFileSync(file, 'utf8');
  const result = patchIndex(original);
  writeIfChanged(file, original, result.source);
  process.stdout.write(
    `${LABEL} ${result.changed ? 'patched' : 'verified'} accepted media types read without parameters (default ON, ${ENV}=false opts out)\n`
  );
}

if (process.argv[1] && import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1])).href) applyPatch();
