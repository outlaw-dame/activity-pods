/**
 * Username suggestion engine.
 *
 * When a username is rejected, this generates up to maxSuggestions alternatives
 * that pass the full moderation pipeline.
 *
 * Strategy:
 *   1. Derive a "safe base" from the raw input (strip separators, lower, truncate).
 *   2. Try numbered variants: {base}{3-digit}
 *   3. Try neutral suffix variants: {base}_{suffix}
 *   4. Fall back to generic neutral bases + random numbers (for when the base itself is blocked).
 *   5. Validate every candidate through checkUsername before returning it.
 *
 * Enumeration resistance: suggestions do not surface which specific term was matched, and a name refused for what
 * it says (profanity, a slur, a blocked or reserved term) is never echoed back as a base: only the neutral fallbacks
 * are offered then. A name that is only taken or badly shaped keeps its base.
 */

import { checkUsername } from './username-checker.mts';

const MAX_BASE_LEN = 16; // keep base short so suffixes fit within 30 chars
const MAX_SUGGESTIONS = 5;
const CANDIDATE_POOL = 40; // how many candidates to try before giving up

const NEUTRAL_SUFFIXES = ['hub', 'hq', 'pod', 'net', 'io', 'spot', 'node', 'desk'];

// Generic fallback bases — single-word English nouns unlikely to be blocked
const FALLBACK_BASES = [
  'explorer',
  'navigator',
  'pioneer',
  'voyager',
  'builder',
  'creator',
  'maker',
  'weaver',
  'anchor',
  'harbor'
];

/**
 * Generate username suggestions for a rejected input.
 *
 * @param {string} rawUsername           - The username the user attempted
 * @param {number} [max=5]              - Maximum suggestions to return
 * @returns {string[]}                   - Validated passing suggestions (may be fewer than max)
 */
export function generateSuggestions(rawUsername: string | null | undefined, max: number = MAX_SUGGESTIONS): string[] {
  // Derive safe base: keep only alphanumeric, lowercase, cap length
  const derived = (rawUsername || '')
    .toLowerCase()
    .replace(/[^a-z0-9]/g, '')
    .slice(0, MAX_BASE_LEN);
  const base = derived && refusedForContent(rawUsername as string) ? '' : derived;

  const candidates = new Set<string>();

  // ── Tier 1: numbered variants on the user's base ─────────────────────────
  if (base.length >= 2) {
    for (let i = 0; i < 12; i++) {
      const n = String(Math.floor(Math.random() * 900) + 100); // 100-999
      candidates.add(`${base}${n}`);
    }
  }

  // ── Tier 2: neutral suffix variants ──────────────────────────────────────
  if (base.length >= 2) {
    for (const suffix of NEUTRAL_SUFFIXES) {
      const candidate = `${base}_${suffix}`;
      if (candidate.length <= 30) candidates.add(candidate);
    }
  }

  // ── Tier 3: fallback bases + number (used when the base itself is blocked) ─
  for (const fb of FALLBACK_BASES) {
    const n = String(Math.floor(Math.random() * 900) + 100);
    candidates.add(`${fb}${n}`);
    if (candidates.size >= CANDIDATE_POOL) break;
  }

  // ── Validate each candidate through the full pipeline ────────────────────
  const suggestions: string[] = [];
  for (const candidate of candidates) {
    if (suggestions.length >= max) break;
    // Quick structural pre-filter to avoid unnecessary pipeline work
    if (candidate.length < 3 || candidate.length > 30) continue;
    if (!/^[a-z0-9._-]+$/.test(candidate)) continue;

    const result = checkUsername(candidate);
    if (result.decision === 'allow') {
      suggestions.push(candidate);
    }
  }

  return suggestions;
}

/** True when the name itself was refused for its content, not for being taken or badly shaped. */
function refusedForContent(rawUsername: string): boolean {
  const result = checkUsername(rawUsername);
  return result.decision === 'block' && result.reasons.some(reason => !reason.startsWith('invalid_'));
}
