// The rules run in a real browser: jsdom doesn't apply these selectors. Each
// element is compared with its twin, the same markup without the attribute:
// let through, it has the twin's `display`; otherwise `none`.
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';
import { compileString } from 'sass';

const url = new URL('./', import.meta.url);
const compile = (body) => compileString(`@use '../index' as granted;\n${body}`, { url: new URL('inline.scss', url), loadPaths: [fileURLToPath(url)] }).css;

const ROLES = ['ADMIN', 'EDITOR', 'FR', 'stations:write', '2fa'];
const LIST = `(ADMIN, EDITOR, FR, 'stations:write', '2fa')`;
const RULES = `(
  editor: EDITOR,
  has-editor: granted.has-role(EDITOR),
  can-publish: granted.any-of(ADMIN, granted.all-of(EDITOR, FR)),
  not-fr: granted.none-of(FR),
  nested: granted.all-of(granted.none-of(granted.all-of(ADMIN, FR), 'stations:write'), granted.any-of(EDITOR, '2fa')),
  signed-in: granted.is-authenticated(),
  signed-in-not-fr: granted.all-of(granted.is-authenticated(), granted.none-of(FR)),
)`;

/** What each attribute must let through, given the classes on <body>. */
const CASES = [
  ['any-role="ADMIN"', (r) => r.has('ADMIN')],
  ['any-role="ADMIN EDITOR"', (r) => r.has('ADMIN') || r.has('EDITOR')],
  ['anyRole="ADMIN EDITOR"', (r) => r.has('ADMIN') || r.has('EDITOR')],
  ['any-role="stations:write 2fa"', (r) => r.has('stations:write') || r.has('2fa')],
  ['any-role="UNKNOWN"', () => false],
  ['any-role="UNKNOWN FR"', (r) => r.has('FR')],
  ['any-role=""', () => false],
  ['all-roles="EDITOR FR"', (r) => r.has('EDITOR') && r.has('FR')],
  ['allRoles="EDITOR stations:write"', (r) => r.has('EDITOR') && r.has('stations:write')],
  ['no-role="FR 2fa"', (r) => !r.has('FR') && !r.has('2fa')],
  ['noRole="FR"', (r) => !r.has('FR')],
  // Documented: a name all-roles or no-role doesn't know is ignored.
  ['all-roles="UNKNOWN"', () => true],
  ['no-role="UNKNOWN"', () => true],
  ['any-role="ADMIN EDITOR" all-roles="FR" no-role="2fa"', (r) => (r.has('ADMIN') || r.has('EDITOR')) && r.has('FR') && !r.has('2fa')],
  ['granted-to="editor"', (r) => r.has('EDITOR')],
  ['granted-to="has-editor"', (r) => r.has('EDITOR')],
  ['granted-to="can-publish"', (r) => r.has('ADMIN') || (r.has('EDITOR') && r.has('FR'))],
  ['grantedTo="can-publish"', (r) => r.has('ADMIN') || (r.has('EDITOR') && r.has('FR'))],
  ['granted-to="not-fr"', (r) => !r.has('FR')],
  ['granted-to="nested"', (r) => !((r.has('ADMIN') && r.has('FR')) || r.has('stations:write')) && (r.has('EDITOR') || r.has('2fa'))],
  ['granted-to="signed-in"', (r) => r.has('authenticated')],
  ['granted-to="signed-in-not-fr"', (r) => r.has('authenticated') && !r.has('FR')],
  ['granted-to="unknown"', () => false],
  ['granted-to="editor not-fr"', () => false],
  ['granted-to="can-publish" no-role="2fa"', (r) => (r.has('ADMIN') || (r.has('EDITOR') && r.has('FR'))) && !r.has('2fa')],
];

const STYLES = '.flex { display: flex } .grid { display: inline-grid } .off { display: none }';
const ELEMENTS = [
  (a) => `<div ${a}></div>`,
  (a) => `<div class="flex" ${a}></div>`,
  (a) => `<span class="grid" ${a}></span>`,
  (a) => `<button ${a}></button>`,
  (a) => `<my-element style="display: inline-flex" ${a}></my-element>`,
  (a) => `<table><tbody><tr ${a}></tr></tbody></table>`,
  // Hidden by the application itself: stays hidden, whatever the roles.
  (a) => `<div class="off" ${a}></div>`,
  (a) => `<div hidden ${a}></div>`,
];

const subsets = (items) => items.reduce((all, item) => all.concat(all.map((set) => [...set, item])), [[]]);

let browser;
before(async () => { browser = await chromium.launch(); });
after(() => browser?.close());

/** Mismatches between the browser and `expected`, for each set of classes on <body>. */
async function mismatches(css, bodies, cases) {
  const page = await browser.newPage();
  const rows = cases.flatMap(([attrs], index) => ELEMENTS.map((el) => ({ index, html: el(`data-x ${attrs}`), twin: el('data-x') })));
  await page.setContent(`<!doctype html><style>${STYLES}\n${css}</style><body>${rows.map((r) => `<section>${r.html}</section><section>${r.twin}</section>`).join('')}`);
  const seen = await page.evaluate((all) => {
    const nodes = [...document.querySelectorAll('[data-x]')];
    return all.map((classes) => {
      document.body.className = classes.join(' ');
      return nodes.map((node) => getComputedStyle(node).display);
    });
  }, bodies);
  await page.close();
  const out = [];
  bodies.forEach((classes, b) => {
    assert.equal(seen[b].length, rows.length * 2);
    rows.forEach((row, i) => {
      const twin = seen[b][i * 2 + 1];
      const expected = cases[row.index][1](new Set(classes)) ? twin : 'none';
      if (seen[b][i * 2] !== expected) out.push(`body="${classes.join(' ')}" ${row.html}: ${seen[b][i * 2]}, expected ${expected}`);
    });
  });
  return out;
}

describe('visibility', () => {
  test('every attribute, on every combination of roles', async () => {
    const css = compile(`@include granted.roles(${LIST}, $rules: ${RULES});`);
    assert.deepEqual(await mismatches(css, subsets([...ROLES, 'authenticated']), CASES), []);
  });

  test('the superuser sees everything, others as without one', async () => {
    const css = compile(`@include granted.roles(${LIST}, $superuser-role: ROOT, $rules: ${RULES});`);
    const cases = CASES.map(([attrs, check]) => [attrs, (r) => r.has('ROOT') || check(r)]);
    assert.deepEqual(await mismatches(css, subsets(['ADMIN', 'EDITOR', 'FR', 'ROOT']), cases), []);
  });

  test('no known role: any-role and granted-to stay hidden', async () => {
    const css = compile('@include granted.roles(());');
    assert.deepEqual(await mismatches(css, [[], ['ADMIN']], [['any-role="ADMIN"', () => false], ['granted-to="x"', () => false]]), []);
  });
});

describe('compilation', () => {
  test('a bare @use emits nothing', () => assert.equal(compile(''), ''));

  test('$apply: false emits nothing', () => {
    assert.equal(compile(`@include granted.roles(${LIST}, $apply: false, $rules: ${RULES});`), '');
  });

  test('a rule on a role missing from the list fails, even when not applied', () => {
    assert.throws(() => compile('@include granted.roles((ADMIN,), $rules: (x: granted.any-of(ADMIN, EDITRO)));'), /rule "x" uses the role "EDITRO"/);
    assert.throws(() => compile('@include granted.roles((ADMIN,), $apply: false, $rules: (x: EDITRO));'), /EDITRO/);
  });

  test('what cannot be a role fails', () => {
    assert.throws(() => compile('@include granted.roles((ADMIN, red));'), /a role is a string/);
    assert.throws(() => compile("@include granted.roles(('A B',));"), /cannot be a role/);
    assert.throws(() => compile('$x: granted.any-of();'), /needs at least one/);
  });
});
