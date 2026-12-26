'use strict';

// domutils 4.1.2 is forced under every HTML parser the Pod ships (GHSA-42h4-gpjh-8xhf, GHSA-67qx-9g9r-35qr), and
// scripts/patch-domutils-v3-names.js keeps the names domutils 3 had. This checks each consumer still does its job:
// post cleanup (sanitize-html), email inlining (juice), CAS (cheerio), RDFa and microdata reading, and the
// domutils functions the advisories were about, on every htmlparser2 copy.
const fs = require('fs');
const path = require('path');
const { createRequire } = require('node:module');

const NM = path.join(__dirname, '..', 'node_modules');

interface ParsedQuad {
  object: { value: string };
}

interface StreamingRdfParser {
  on(event: string, listener: (...args: any[]) => void): unknown;
  write(chunk: string): unknown;
  end(): unknown;
}

type StreamingRdfParserConstructor = new (options: Record<string, unknown>) => StreamingRdfParser;

function htmlparserCopies() {
  const found: string[] = [];
  const walk = (dir: string, depth: number) => {
    if (depth > 8 || !fs.existsSync(dir)) return;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (!entry.isDirectory() || entry.name === '.bin') continue;
      const full = path.join(dir, entry.name);
      if (entry.name === 'htmlparser2' && fs.existsSync(path.join(full, 'package.json'))) found.push(full);
      if (entry.name.startsWith('@')) walk(full, depth);
      else walk(path.join(full, 'node_modules'), depth + 1);
    }
  };
  walk(NM, 0);
  return found;
}

test('every domutils copy is the fixed 4.1.2', () => {
  const versions = new Set();
  const walk = (dir: string, depth: number) => {
    if (depth > 8 || !fs.existsSync(dir)) return;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (!entry.isDirectory() || entry.name === '.bin') continue;
      const full = path.join(dir, entry.name);
      if (entry.name === 'domutils' && fs.existsSync(path.join(full, 'package.json'))) {
        versions.add(JSON.parse(fs.readFileSync(path.join(full, 'package.json'), 'utf8')).version);
      }
      if (entry.name.startsWith('@')) walk(full, depth);
      else walk(path.join(full, 'node_modules'), depth + 1);
    }
  };
  walk(NM, 0);
  expect([...versions]).toEqual(['4.1.2']);
});

test('sanitize-html still cleans posts', () => {
  const sanitize = require('sanitize-html');
  expect(sanitize('<p>Hi<script>x()</script> <a href="javascript:x">l</a></p>')).toBe('<p>Hi <a>l</a></p>');
  expect(sanitize('<p>a &amp; <b>b</b></p>', { allowedTags: [], allowedAttributes: {} })).toBe('a &amp; b');
});

test('every htmlparser2 copy parses, queries and reads feeds', () => {
  const copies = htmlparserCopies();
  expect(copies.length).toBeGreaterThan(0);
  for (const dir of copies) {
    const hp = require(dir);
    if (!hp.parseDocument) continue;
    const doc = hp.parseDocument('<div><p id="a">One <b>two</b></p><p>three</p></div>');
    const DU = hp.DomUtils;
    const ps = DU.findAll((n: { name?: string }) => n.name === 'p', doc.children);
    expect(ps).toHaveLength(2);
    expect(DU.textContent(ps[0])).toBe('One two');
    expect(DU.removeSubsets([ps[0], ps[0].children[1]])).toHaveLength(1);
    expect(DU.getElementById('a', doc.children)).toBe(ps[0]);
    const feed = hp.parseFeed(
      '<rss version="2.0"><channel><title>T</title><item><title>I</title><link>https://x.example/1</link></item></channel></rss>'
    );
    expect(feed.title).toBe('T');
    expect(feed.items).toHaveLength(1);
  }
});

test('cheerio selects and juice inlines on domutils 4', () => {
  expect(require('juice')('<style>p{color:red}</style><p>a</p>')).toMatch(/<p style="color: red;">a<\/p>/);
  const cheerio = createRequire(createRequire(require.resolve('passport-cas2')).resolve('cas'))('cheerio');
  const $ = cheerio.load('<div class="x"><p>Hi <b>there</b></p><p>2</p></div>');
  expect($('div.x p')).toHaveLength(2);
  expect($('p').first().text()).toBe('Hi there');
});

function quadsFrom(
  Parser: StreamingRdfParserConstructor,
  html: string,
  options: Record<string, unknown>
): Promise<ParsedQuad[]> {
  return new Promise((resolve, reject) => {
    const out: ParsedQuad[] = [];
    const parser = new Parser(options);
    parser.on('data', (q: ParsedQuad) => out.push(q));
    parser.on('error', reject);
    parser.on('end', () => resolve(out));
    parser.write(html);
    parser.end();
  });
}

test('RDFa and microdata are still read', async () => {
  const { RdfaParser } = require('rdfa-streaming-parser');
  const rdfa = await quadsFrom(
    RdfaParser,
    '<html><body vocab="http://schema.org/" typeof="Person"><span property="name">Ada</span></body></html>',
    { baseIRI: 'https://x.example/', contentType: 'text/html' }
  );
  expect(rdfa.some(q => q.object.value === 'Ada')).toBe(true);
  const { MicrodataRdfParser } = require('microdata-rdf-streaming-parser');
  const micro = await quadsFrom(
    MicrodataRdfParser,
    '<div itemscope itemtype="http://schema.org/Person"><span itemprop="name">Ada</span></div>',
    { baseIRI: 'https://x.example/' }
  );
  expect(micro.some(q => q.object.value === 'Ada')).toBe(true);
});
