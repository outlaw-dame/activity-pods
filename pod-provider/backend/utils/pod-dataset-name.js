'use strict';

// Pod dataset names that both Jena Fuseki and Oxigraph accept. Oxigraph's server (activitypods/oxigraph-docker,
// src/datasets.rs is_valid_name) takes 1 to 128 ASCII letters, digits, `_`, `-` and `.`, not starting with `.`;
// Fuseki takes all of those. SemApps 1.3.6 usernames may also hold `+` and start with `.`, which Oxigraph refuses,
// so a Pod with such a name could not move to Oxigraph. Signup already keeps user-chosen names to
// [a-z0-9._-] without leading punctuation (utils/username-checker.mts); this check covers every path that creates
// a Pod dataset.

const MAX_LENGTH = 128;
const VALID_NAME = /^[A-Za-z0-9_-][A-Za-z0-9_.-]*$/;

/** Returns null for a valid name, else a short reason. */
const podDatasetNameProblem = name => {
  if (typeof name !== 'string' || name.length === 0) return 'empty';
  if (name.length > MAX_LENGTH) return `longer than ${MAX_LENGTH} characters`;
  if (name.startsWith('.')) return 'starts with a dot';
  if (!VALID_NAME.test(name)) return 'has a character other than ASCII letters, digits, _ - .';
  return null;
};

const isValidPodDatasetName = name => podDatasetNameProblem(name) === null;

module.exports = { podDatasetNameProblem, isValidPodDatasetName, MAX_LENGTH };
