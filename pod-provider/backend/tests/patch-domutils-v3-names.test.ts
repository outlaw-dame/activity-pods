/**
 * domutils 4.1.2 is forced everywhere for GHSA-42h4-gpjh-8xhf and GHSA-67qx-9g9r-35qr; the patch puts back the
 * six domhandler re-exports domutils 3 had, which css-select 5 and cheerio-select still call.
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const { LINE, MARKER, patchSource, applyPatch } = require('../scripts/patch-domutils-v3-names.js');

const ENTRY = 'export * from "./feeds.js";\nexport * from "./traversal.js";\n//# sourceMappingURL=index.js.map\n';

function fakeTree(version = '4.1.2') {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'domutils-'));
  for (const dir of [path.join(root, 'domutils'), path.join(root, 'css-select', 'node_modules', 'domutils')]) {
    fs.mkdirSync(path.join(dir, 'dist'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'domutils', version }));
    fs.writeFileSync(path.join(dir, 'dist', 'index.js'), ENTRY);
    fs.writeFileSync(path.join(dir, 'dist', 'index.d.ts'), 'export * from "./traversal.js";\n');
  }
  return root;
}

describe('domutils 3 names on domutils 4.1.2', () => {
  test('adds the six names once, after the last export', () => {
    const { source, changed } = patchSource(ENTRY, 'domutils/dist/index.js');
    expect(changed).toBe(true);
    expect(source).toContain(`export * from "./traversal.js";\n${LINE}`);
    for (const name of ['isTag', 'isCDATA', 'isText', 'isComment', 'isDocument', 'hasChildren'])
      expect(LINE).toContain(name);
    expect(patchSource(source, 'domutils/dist/index.js')).toEqual({ source, changed: false });
  });

  test('refuses a file it does not recognise or a drifted patch', () => {
    expect(() => patchSource('export * from "./other.js";\n', 'domutils/dist/index.js')).toThrow('refusing');
    expect(() => patchSource(`${ENTRY}// ${MARKER}\n// ${MARKER}\n`, 'domutils/dist/index.js')).toThrow('drifted');
  });

  test('patches every copy, nested ones too, and refuses any other version', () => {
    const root = fakeTree();
    expect(applyPatch(root).filter((r: { changed: boolean }) => r.changed)).toHaveLength(4);
    expect(applyPatch(root).every((r: { changed: boolean }) => !r.changed)).toBe(true);
    expect(
      fs.readFileSync(path.join(root, 'css-select', 'node_modules', 'domutils', 'dist', 'index.js'), 'utf8')
    ).toContain(MARKER);
    expect(() => applyPatch(fakeTree('3.2.2'))).toThrow('expected only the forced 4.1.2');
  });
});
