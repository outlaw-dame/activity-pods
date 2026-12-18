/**
 * Username moderation pipeline — Phase 1 deterministic core
 *
 * Tiers:
 *   A  Shape validation     — hard constraints, pure regex
 *   B  Unicode normalize    — NFKC + casefold + strip controls
 *   C  Unicode security     — confusable detection via unicode-confusables (UTS #39 fallback)
 *   D  Canonicalize         — no separators, collapse repeats, leet decode
 *   E  Lexical blocklist    — obscenity (English dataset + server-only curated terms) + custom lists
 *   F  Fuzzy matching       — Levenshtein distance against blocked/reserved terms
 *   G  Protected namespaces — exact + canonical exact match
 */

import { createRequire } from 'node:module';
import { isConfusing, rectifyConfusion } from 'unicode-confusables';
import {
  DataSet,
  RegExpMatcher,
  englishDataset,
  englishRecommendedTransformers,
  parseRawPattern
} from 'obscenity';
import { distance } from 'fastest-levenshtein';

interface BlockedTerm {
  term: string;
  category: string;
  severity: 'block' | 'review';
  matchModes: string[];
}
interface BlockedTermsConfig {
  version: string;
  terms: BlockedTerm[];
}
interface CuratedTerm {
  id: string;
  pattern: string;
  allow?: string[];
}
interface CuratedTermsConfig {
  version: string;
  terms: CuratedTerm[];
  allow: string[];
}
interface ReservedNamesConfig {
  version: string;
  reserved: string[];
}
export type UsernameDecision = 'allow' | 'block' | 'review';
export interface UsernameScores {
  confusableDetected?: boolean;
  fuzzyScore?: number;
  fuzzyMatchedTerm?: string | null;
}
export interface UsernameArtifacts {
  raw: unknown;
  normalized: string | null;
  canonical: string | null;
  skeleton: string | null;
}
export interface UsernameCheckResult {
  decision: UsernameDecision;
  reasons: string[];
  message: string | null;
  scores: UsernameScores;
  artifacts: UsernameArtifacts;
  policyVersion: string;
}
type ShapeResult = { ok: true } | { ok: false; reason: string; message: string };
interface LexicalResult {
  blocked: boolean;
  severity: 'block' | 'review' | null;
  matchedTerm: string | null;
  reason: string | null;
}
interface FuzzyResult {
  blocked: boolean;
  severity: 'block' | 'review' | null;
  matchedTerm: string | null;
  score: number;
}
interface NamespaceResult {
  blocked: boolean;
  severity?: 'block';
  reason: string | null;
}

// JSON is loaded with require so that it stays synchronous and is shared with CommonJS callers.
const require = createRequire(import.meta.url);
const blockedConfig = require('../config/moderation/blocked-terms.json') as BlockedTermsConfig;
const reservedConfig = require('../config/moderation/reserved-names.json') as ReservedNamesConfig;
// Server-only: this list never ships to the browser, which asks GET /v1/usernames/available instead.
const curatedConfig = require('../config/moderation/curated-terms.json') as CuratedTermsConfig;

// ─── Constants ────────────────────────────────────────────────────────────────

export const POLICY_VERSION = blockedConfig.version;

// Username shape constraints
const MIN_LEN = 3;
const MAX_LEN = 30;
// Allowed: lowercase a-z, 0-9, dot, underscore, hyphen
const ALLOWED_CHARSET = /^[a-z0-9._-]+$/;
// Must not start or end with punctuation
const NO_LEADING_PUNCT = /^[._-]/;
const NO_TRAILING_PUNCT = /[._-]$/;
// No repeated punctuation runs longer than 1
const REPEATED_PUNCT = /[._-]{2,}/;
// No all-numeric
const ALL_NUMERIC = /^\d+$/;
// No email-like shape
const EMAIL_LIKE = /^[^@]+@[^@]+$/;

// Leet-speak map for canonicalization
const LEET_MAP: Record<string, string> = {
  0: 'o',
  1: 'i',
  3: 'e',
  4: 'a',
  5: 's',
  6: 'g',
  7: 't',
  8: 'b',
  9: 'g',
  '@': 'a',
  $: 's',
  '!': 'i',
  '+': 't'
};

// ─── Profanity and slur matcher ───────────────────────────────────────────────
// obscenity (MIT, pinned in package.json) handles lookalike letters, leetspeak and stretched spellings, and lets each
// term carry the ordinary words that contain it ("classic", "raccoon"), so sub-word matches don't block real words.
// Its English dataset is topped up with our curated terms; `allow` holds words that contain a term but are innocent.

export const CURATED_TERMS_VERSION = curatedConfig.version;

function buildObscenityMatcher(): RegExpMatcher {
  const dataset = new DataSet<{ originalWord: string }>().addAll(englishDataset);
  for (const term of curatedConfig.terms) {
    dataset.addPhrase(phrase => {
      phrase.setMetadata({ originalWord: term.id }).addPattern(parseRawPattern(term.pattern));
      for (const word of term.allow || []) phrase.addWhitelistedTerm(word);
      return phrase;
    });
  }
  const built = dataset.build();
  return new RegExpMatcher({
    ...built,
    whitelistedTerms: [...(built.whitelistedTerms || []), ...curatedConfig.allow],
    ...englishRecommendedTransformers
  });
}

const obscenityMatcher = buildObscenityMatcher();

/**
 * True when a username form contains profanity or a slur. Separators are tried both as word breaks (so `|jap|`
 * matches "jap_x" but not "japan") and removed (so "n.i.g.g.e.r" is still one word).
 */
export function containsObscenity(form: string): boolean {
  const spaced = form.replace(/[._-]+/g, ' ');
  const joined = form.replace(/[._-]+/g, '');
  return obscenityMatcher.hasMatch(spaced) || (joined !== spaced && obscenityMatcher.hasMatch(joined));
}

// ─── Blocklist helpers ────────────────────────────────────────────────────────

/**
 * Returns blocked terms as { term, category, severity, matchModes }[]
 * separated by severity.
 */
const hardBlockTerms = blockedConfig.terms.filter(t => t.severity === 'block');
const reviewTerms = blockedConfig.terms.filter(t => t.severity === 'review');
const allBlockedTermStrings = blockedConfig.terms.map(t => t.term);

const reservedSet = new Set(reservedConfig.reserved.map(s => s.toLowerCase()));
const reservedList = reservedConfig.reserved.map(s => s.toLowerCase());

// ─── Fuzzy thresholds ─────────────────────────────────────────────────────────
// We use Levenshtein distance (lower = more similar).
// For a string of length N, allow at most floor(N * tolerance) edits.
const HARD_BLOCK_TOLERANCE = 0.1; // >= 90% similar → block
const REVIEW_TOLERANCE = 0.15; // >= 85% similar → review

function similarityScore(a: string, b: string): number {
  // Normalized similarity: 0..100 (100 = identical)
  if (a === b) return 100;
  const maxLen = Math.max(a.length, b.length);
  if (maxLen === 0) return 100;
  return Math.round((1 - distance(a, b) / maxLen) * 100);
}

// ─── Stage A: shape validation ────────────────────────────────────────────────

function validateShape(username: unknown): ShapeResult {
  if (typeof username !== 'string' || username.length === 0) {
    return { ok: false, reason: 'invalid_empty', message: 'Username is required' };
  }
  // Lowercase before length check so we can give accurate feedback
  const lower = username.toLowerCase();
  if (lower.length < MIN_LEN) {
    return { ok: false, reason: 'invalid_length', message: `Username must be at least ${MIN_LEN} characters` };
  }
  if (lower.length > MAX_LEN) {
    return { ok: false, reason: 'invalid_length', message: `Username must be at most ${MAX_LEN} characters` };
  }
  if (!ALLOWED_CHARSET.test(lower)) {
    return {
      ok: false,
      reason: 'invalid_charset',
      message: 'Username may only contain letters, digits, dots, underscores, and hyphens'
    };
  }
  if (NO_LEADING_PUNCT.test(lower)) {
    return { ok: false, reason: 'invalid_format', message: 'Username must not start with punctuation' };
  }
  if (NO_TRAILING_PUNCT.test(lower)) {
    return { ok: false, reason: 'invalid_format', message: 'Username must not end with punctuation' };
  }
  if (REPEATED_PUNCT.test(lower)) {
    return {
      ok: false,
      reason: 'invalid_format',
      message: 'Username must not contain consecutive punctuation characters'
    };
  }
  if (ALL_NUMERIC.test(lower)) {
    return { ok: false, reason: 'invalid_format', message: 'Username must not be all numbers' };
  }
  if (EMAIL_LIKE.test(lower)) {
    return { ok: false, reason: 'invalid_format', message: 'Username must not look like an email address' };
  }
  return { ok: true };
}

// ─── Stage B: Unicode normalization ──────────────────────────────────────────

function normalizeUnicode(raw: string): string {
  let s = raw;
  // NFKC: decompose + compose, maps ﬁ→fi, ² →2, etc.
  s = s.normalize('NFKC');
  // Lowercase / casefold
  s = s.toLowerCase();
  // Strip Unicode control characters, default-ignorable code points, zero-width chars
  // eslint-disable-next-line no-control-regex
  s = s.replace(
    // eslint-disable-next-line no-control-regex, no-misleading-character-class -- Deliberately match individual control or ignorable code points at this input boundary.
    /[\u0000-\u001F\u007F-\u009F\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180B-\u180D\u200B-\u200F\u202A-\u202E\u2060-\u2064\u206A-\u206F\uFE00-\uFE0F\uFEFF\uFFF0-\uFFFB]/g,
    ''
  );
  s = s.trim();
  return s;
}

// ─── Stage C: Unicode security ────────────────────────────────────────────────

function analyzeUnicodeSecurity(normalized: string): {
  hasInvisible: boolean; hasMixedScript: boolean; isConfusableChar: boolean; skeleton: string;
} {
  const hasInvisible = normalized.length === 0 || /[\u200B-\u200F\uFEFF]/.test(normalized);
  const hasMixedScript = detectMixedScript(normalized);
  const isConfusableChar = isConfusing(normalized);
  const skeleton = rectifyConfusion(normalized);

  return { hasInvisible, hasMixedScript, isConfusableChar, skeleton };
}

/**
 * Rough mixed-script detector: if the string contains both Latin (a-z0-9)
 * and non-Latin non-ASCII characters (Cyrillic, Greek, etc.), flag it.
 */
function detectMixedScript(s: string): boolean {
  const hasLatin = /[a-z0-9._-]/.test(s);
  // eslint-disable-next-line no-control-regex -- Deliberately match individual control or ignorable code points at this input boundary.
  const hasNonLatin = /[^\x00-\x7F]/.test(s);
  return hasLatin && hasNonLatin;
}

// ─── Stage D: canonicalization ────────────────────────────────────────────────

/**
 * Build canonical form from a (possibly non-ASCII) string.
 * NOTE: rectifyConfusion is intentionally NOT applied here — it maps valid
 * ASCII chars like 'm'→'rn', corrupting the leet-decode result.
 * Confusable-skeleton logic lives exclusively in Stage C (analyzeUnicodeSecurity).
 */
function canonicalize(normalized: string): string {
  let s = normalized;
  // 1. Remove separators
  s = s.replace(/[._-]/g, '');
  // 2. Collapse repeated characters: sluuuurr → slur (max 2 identical in a row)
  s = s.replace(/(.)\1{2,}/g, '$1$1');
  // 3. Leet decode (digit and symbol substitutions)
  s = s.replace(/[013456789@$!+]/g, ch => LEET_MAP[ch] || ch);
  // 4. Collapse again after leet decode (e.g. 1337 → iiig → iig)
  s = s.replace(/(.)\1{2,}/g, '$1$1');
  return s;
}

// ─── Stage E: lexical blocklist ───────────────────────────────────────────────

/**
 * Run the obscenity matcher and the custom blocklist against multiple forms.
 * Returns { blocked: bool, severity: 'block'|'review'|null, matchedTerm: string|null }
 */
function checkLexical(forms: string[], obscenityForms: string[] = forms): LexicalResult {
  for (const form of obscenityForms) {
    // Profanity and slurs always block; they are never sent for review.
    if (containsObscenity(form)) {
      return { blocked: true, severity: 'block', matchedTerm: form, reason: 'profanity' };
    }
  }

  // Custom blocklist: check each form against each term's match modes
  for (const entry of hardBlockTerms) {
    for (const form of forms) {
      if (entry.matchModes.includes('exact') && form === entry.term) {
        return { blocked: true, severity: 'block', matchedTerm: entry.term, reason: 'blocked_term' };
      }
      if (entry.matchModes.includes('canonical') && form.includes(entry.term)) {
        return { blocked: true, severity: 'block', matchedTerm: entry.term, reason: 'blocked_term_contains' };
      }
    }
  }
  for (const entry of reviewTerms) {
    for (const form of forms) {
      if (entry.matchModes.includes('exact') && form === entry.term) {
        return { blocked: true, severity: 'review', matchedTerm: entry.term, reason: 'review_term' };
      }
      if (entry.matchModes.includes('canonical') && form.includes(entry.term)) {
        return { blocked: true, severity: 'review', matchedTerm: entry.term, reason: 'review_term_contains' };
      }
    }
  }
  return { blocked: false, severity: null, matchedTerm: null, reason: null };
}

// ─── Stage F: fuzzy matching ──────────────────────────────────────────────────

function checkFuzzy(canonical: string): FuzzyResult {
  const len = canonical.length;
  // Very short strings get strict exact-only treatment to avoid false positives
  if (len < 4) return { blocked: false, severity: null, matchedTerm: null, score: 0 };

  let bestScore = 0;
  let bestTerm: string | null = null;

  for (const term of allBlockedTermStrings) {
    // Only fuzzy-check terms where matchModes includes 'fuzzy'
    const entry = blockedConfig.terms.find(t => t.term === term);
    if (!entry || !entry.matchModes.includes('fuzzy')) continue;

    const score = similarityScore(canonical, term);
    if (score > bestScore) {
      bestScore = score;
      bestTerm = term;
    }
  }

  // Also check reserved names
  for (const reserved of reservedList) {
    const score = similarityScore(canonical, reserved);
    if (score > bestScore) {
      bestScore = score;
      bestTerm = reserved;
    }
  }

  const hardBlockThreshold = Math.round((1 - HARD_BLOCK_TOLERANCE) * 100); // 90
  const reviewThreshold = Math.round((1 - REVIEW_TOLERANCE) * 100); // 85

  if (bestScore >= hardBlockThreshold) {
    return { blocked: true, severity: 'block', matchedTerm: bestTerm, score: bestScore };
  }
  if (bestScore >= reviewThreshold) {
    return { blocked: true, severity: 'review', matchedTerm: bestTerm, score: bestScore };
  }
  return { blocked: false, severity: null, matchedTerm: null, score: bestScore };
}

// ─── Stage G: protected namespace check ──────────────────────────────────────

function checkProtectedNamespace(normalized: string, canonical: string): NamespaceResult {
  if (reservedSet.has(normalized)) {
    return { blocked: true, severity: 'block', reason: 'reserved_exact' };
  }
  if (reservedSet.has(canonical)) {
    return { blocked: true, severity: 'block', reason: 'reserved_canonical' };
  }
  // Check if username starts with a reserved prefix
  const reservedPrefixes = ['admin-', 'support-', 'official-', 'staff-', 'mod-', 'security-'];
  for (const prefix of reservedPrefixes) {
    if (normalized.startsWith(prefix) || canonical.startsWith(prefix.replace('-', ''))) {
      return { blocked: true, severity: 'block', reason: 'reserved_prefix' };
    }
  }
  return { blocked: false, reason: null };
}

// ─── Main entrypoint ─────────────────────────────────────────────────────────

/**
 * @param {string} rawUsername
 * @returns {{ decision: 'allow'|'block'|'review', reasons: string[], scores: object, artifacts: object, policyVersion: string }}
 */
export function checkUsername(rawUsername: unknown): UsernameCheckResult {
  const reasons: string[] = [];
  const scores: UsernameScores = {};

  // Stage A: shape
  const shapeResult = validateShape(rawUsername);
  if (!shapeResult.ok) {
    return {
      decision: 'block',
      reasons: [shapeResult.reason],
      message: shapeResult.message,
      scores,
      artifacts: { raw: rawUsername, normalized: null, canonical: null, skeleton: null },
      policyVersion: POLICY_VERSION
    };
  }

  // Stage B: normalize
  const normalized = normalizeUnicode(rawUsername as string);
  if (!normalized) {
    return {
      decision: 'block',
      reasons: ['empty_after_normalization'],
      message: 'Username is empty after normalization',
      scores,
      artifacts: { raw: rawUsername, normalized, canonical: null, skeleton: null },
      policyVersion: POLICY_VERSION
    };
  }

  // Stage C: unicode security
  const unicodeSec = analyzeUnicodeSecurity(normalized);
  const skeleton = unicodeSec.skeleton || normalized;

  if (unicodeSec.hasInvisible) {
    reasons.push('invisible_characters');
  }
  if (unicodeSec.hasMixedScript) {
    reasons.push('mixed_script');
  }
  if (reasons.length > 0) {
    return {
      decision: 'block',
      reasons,
      message: 'Username not allowed',
      scores,
      artifacts: { raw: rawUsername, normalized, canonical: null, skeleton },
      policyVersion: POLICY_VERSION
    };
  }

  // Stage D: canonicalize
  const canonical = canonicalize(normalized);
  // Only compute skeleton-based canonical when input actually has non-ASCII chars
  // (unicode-confusables over-maps ASCII chars like 'm'→'rn' which corrupts results)
  // eslint-disable-next-line no-control-regex -- Deliberately match individual control or ignorable code points at this input boundary.
  const hasNonAscii = /[^\x00-\x7F]/.test(normalized);
  const canonicalFromSkeleton = hasNonAscii ? canonicalize(skeleton) : canonical;

  if (hasNonAscii && canonical !== canonicalFromSkeleton) {
    scores.confusableDetected = true;
  }

  // Build candidate forms for lexical checks
  const forms = Array.from(new Set([normalized, canonical, skeleton, canonicalFromSkeleton]));
  // The confusables skeleton suits our own short blocklist (it maps "adrnin" to "admin"), but for plain ASCII it
  // rewrites letters ("manuscript" to "rnanuscript"), which defeats the obscenity matcher's allowlist. obscenity
  // resolves lookalike characters itself, so it gets the skeleton forms only for non-ASCII input.
  const obscenityForms = hasNonAscii ? forms : Array.from(new Set([normalized, canonical]));

  // Stage E: lexical
  const lexResult = checkLexical(forms, obscenityForms);
  if (lexResult.blocked) {
    if (lexResult.severity === 'block') {
      return {
        decision: 'block',
        reasons: [lexResult.reason as string],
        message: 'Username not allowed',
        scores,
        artifacts: { raw: rawUsername, normalized, canonical, skeleton },
        policyVersion: POLICY_VERSION
      };
    }
    reasons.push(lexResult.reason as string);
  }

  // Stage F: fuzzy
  const fuzzyResult = checkFuzzy(canonical);
  scores.fuzzyScore = fuzzyResult.score;
  scores.fuzzyMatchedTerm = fuzzyResult.matchedTerm;

  if (fuzzyResult.blocked) {
    if (fuzzyResult.severity === 'block') {
      return {
        decision: 'block',
        reasons: ['fuzzy_blocked_term'],
        message: 'Username not allowed',
        scores,
        artifacts: { raw: rawUsername, normalized, canonical, skeleton },
        policyVersion: POLICY_VERSION
      };
    }
    reasons.push('fuzzy_review_term');
  }

  // Also fuzzy check the skeleton form to catch confusable-encoded blocked terms
  // Only meaningful when input had non-ASCII characters
  if (hasNonAscii && skeleton !== normalized) {
    const fuzzySkeletonResult = checkFuzzy(canonicalFromSkeleton);
    if (fuzzySkeletonResult.blocked && fuzzySkeletonResult.severity === 'block') {
      return {
        decision: 'block',
        reasons: ['confusable_blocked_term'],
        message: 'Username not allowed',
        scores,
        artifacts: { raw: rawUsername, normalized, canonical, skeleton },
        policyVersion: POLICY_VERSION
      };
    }
  }

  // Stage G: protected namespace
  const nsResult = checkProtectedNamespace(normalized, canonical);
  if (nsResult.blocked) {
    return {
      decision: 'block',
      reasons: [nsResult.reason as string],
      message: 'This username is reserved',
      scores,
      artifacts: { raw: rawUsername, normalized, canonical, skeleton },
      policyVersion: POLICY_VERSION
    };
  }

  // Aggregate decision
  const decision = reasons.length > 0 ? 'review' : 'allow';

  return {
    decision,
    reasons,
    message: decision === 'allow' ? null : 'Username flagged for review',
    scores,
    artifacts: { raw: rawUsername, normalized, canonical, skeleton },
    policyVersion: POLICY_VERSION
  };
}
