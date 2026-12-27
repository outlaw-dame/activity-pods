// Fails when a pull request adds a JavaScript file (.js, .cjs, .mjs, .jsx) anywhere in the repository, outside the
// allow list in .github/javascript-allowlist.txt. New code is written in TypeScript (docs/typescript.md); the
// JavaScript files that already exist are not affected, and moving one (a rename that keeps it JavaScript) is not an
// addition. Renaming a TypeScript file to JavaScript is.
//
// Usage, from anywhere in the repository (Node 22.18+ runs this file as it is):
//   node pod-provider/backend/scripts/check-no-new-javascript.mts [--base origin/master] [--allowlist <file>]
// --base defaults to origin/$GITHUB_BASE_REF in a pull request's workflow run, else origin/master. The base must be
// fetched with enough history to find the merge base (actions/checkout with fetch-depth: 0).

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const JAVASCRIPT = /\.(?:js|cjs|mjs|jsx)$/iu;

/** Whether a repository path is a JavaScript file by its extension. */
export const isJavaScript = (file: string): boolean => JAVASCRIPT.test(file);

/**
 * A glob as a regular expression over a repository path (forward slashes): `**` matches any number of whole
 * directories (`a/**` everything under a, `**\/x` x in any directory), `*` anything within one path segment, `?` one
 * character other than `/`, and `{a,b}` either alternative. Every other character matches itself.
 */
export const globToRegExp = (glob: string): RegExp => {
  let source = '';
  let braces = 0;
  for (let index = 0; index < glob.length; index += 1) {
    const char = glob[index] as string;
    if (char === '*') {
      if (glob[index + 1] === '*') {
        const atStart = index === 0 || glob[index - 1] === '/';
        const atEnd = index + 2 === glob.length || glob[index + 2] === '/';
        if (atStart && atEnd) {
          // A whole segment of its own: any number of directories, none included.
          if (glob[index + 2] === '/') {
            source += '(?:[^/]+/)*';
            index += 2;
          } else {
            source += '.*';
            index += 1;
          }
          continue;
        }
      }
      source += '[^/]*';
    } else if (char === '?') {
      source += '[^/]';
    } else if (char === '{') {
      braces += 1;
      source += '(?:';
    } else if (char === '}' && braces > 0) {
      braces -= 1;
      source += ')';
    } else if (char === ',' && braces > 0) {
      source += '|';
    } else {
      source += char.replace(/[.+^$(){}|[\]\\]/u, '\\$&');
    }
  }
  if (braces !== 0) throw new Error(`Unbalanced braces in allow-list pattern ${glob}`);
  return new RegExp(`^${source}$`, 'u');
};

/** The patterns of an allow-list file: one glob per line; blank lines and lines starting with # are left out. */
export const parseAllowList = (text: string): RegExp[] =>
  text
    .split(/\r?\n/u)
    .map(line => line.trim())
    .filter(line => line !== '' && !line.startsWith('#'))
    .map(globToRegExp);

export const isAllowed = (file: string, patterns: readonly RegExp[]): boolean =>
  patterns.some(pattern => pattern.test(file));

/**
 * The JavaScript files a change adds, outside the allow list, from `git diff -z --name-status -M --diff-filter=AR`:
 * an added file, or a rename whose new name is JavaScript and whose old name was not. The output is NUL-delimited
 * (status, then one path, or two for a rename or copy), so a path with non-ASCII characters, tabs or quotes is read
 * as it is instead of in Git's quoted form.
 */
export const newJavaScriptFiles = (nameStatus: string, patterns: readonly RegExp[]): string[] => {
  const added: string[] = [];
  const fields = nameStatus.split('\0');
  let index = 0;
  while (index < fields.length) {
    const status = (fields[index++] ?? '').trim();
    if (status === '') continue;
    const twoPaths = status.startsWith('R') || status.startsWith('C');
    const first = fields[index++] ?? '';
    const second = twoPaths ? (fields[index++] ?? '') : undefined;
    let file: string | undefined;
    if (status === 'A') file = first;
    else if (status.startsWith('R') && second !== undefined && !isJavaScript(first)) file = second;
    if (file !== undefined && file !== '' && isJavaScript(file) && !isAllowed(file, patterns)) added.push(file);
  }
  return added;
};

const argument = (args: readonly string[], name: string): string | undefined => {
  const index = args.indexOf(name);
  return index >= 0 ? args[index + 1] : undefined;
};

const main = (args: readonly string[]) => {
  const git = (...gitArgs: string[]) => execFileSync('git', gitArgs, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  const root = git('rev-parse', '--show-toplevel').trim();
  const base =
    argument(args, '--base') ||
    (process.env.GITHUB_BASE_REF ? `origin/${process.env.GITHUB_BASE_REF}` : 'origin/master');
  const allowListFile = path.resolve(root, argument(args, '--allowlist') || '.github/javascript-allowlist.txt');
  const patterns = parseAllowList(fs.readFileSync(allowListFile, 'utf8'));
  const nameStatus = git('-C', root, 'diff', '-z', '--name-status', '-M', '--diff-filter=AR', `${base}...HEAD`);
  const added = newJavaScriptFiles(nameStatus, patterns);
  if (added.length === 0) {
    console.log(`No new JavaScript files since ${base}.`);
    return 0;
  }
  for (const file of added) {
    console.log(
      `::error file=${file}::New JavaScript file. Write it in TypeScript (.mts or .ts), or add it to .github/javascript-allowlist.txt with the reason it must be JavaScript.`
    );
  }
  console.error(`${added.length} new JavaScript file(s) since ${base}:\n${added.map(file => `  ${file}`).join('\n')}`);
  return 1;
};

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2));
}
