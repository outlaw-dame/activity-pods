/**
 * Gap 8 (app permissions): an app that asks for Control over a kind of data can change who sees all of it, other
 * apps' items included. The owner keeps that right, as Bluesky keeps changing a space's members apart from writing
 * in it, but the approval screen says it in plain words.
 */
const fs = require('fs');
const path = require('path');

const frontend = path.join(__dirname, '../../frontend/src');

function authorizationKeys(locale: string): Record<string, string> {
  const source = fs.readFileSync(path.join(frontend, `config/messages/${locale}.ts`), 'utf8');
  const block = /authorization: \{([\s\S]*?)\n {4}\}/u.exec(source)![1]!;
  const pairs = [...block.matchAll(/^ +(\w+):\s+(['"])(.+)\2,?$/gmu)];
  return Object.fromEntries(pairs.map(match => [match[1], match[3]]));
}

describe('approval screen: Control in plain words', () => {
  test.each(['en', 'es', 'fr', 'ja', 'pt'])('%s names Control as sharing and explains it', locale => {
    const keys = authorizationKeys(locale);
    expect(keys.control).not.toMatch(/^(Control|Controlar|Administrar|Administrer|管理)$/u);
    expect(keys.control_help!.length).toBeGreaterThan(30);
  });

  test('the English explanation says who can see them and that other apps items are included', () => {
    const help = authorizationKeys('en').control_help!;
    expect(help).toContain('who can see them');
    expect(help).toContain('other apps');
  });

  test('the list shows the explanation under any access need with Control', () => {
    const source = fs.readFileSync(path.join(frontend, 'common/list/AccessNeedsList.tsx'), 'utf8');
    expect(source).toContain("help: hasControl ? translate('app.authorization.control_help') : undefined");
  });
});
