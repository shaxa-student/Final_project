// One-off codemod: wrap user-visible English strings in TSX with tr("...") using the
// TypeScript parser (not regexes), so code such as generics, class names and keys is untouched.
// Usage: node scripts/i18n_wrap.mjs apps/web/components/file.tsx [...]
import fs from 'node:fs';
import {createRequire} from 'node:module';

const require = createRequire(import.meta.url + '/../../apps/web/');
const ts = require('typescript');

const TEXT_ATTRS = new Set(['placeholder', 'aria-label', 'title', 'alt']);
const SKIP_ATTRS = new Set(['className', 'key', 'href', 'role', 'type', 'id', 'name', 'value', 'download', 'src', 'htmlFor', 'aria-current', 'autoComplete']);
const looksLikeText = s => /[A-Za-z]{2}/.test(s) && (/\s/.test(s.trim()) || /^[A-Z]/.test(s.trim())) && !/^[a-z_]+$/.test(s.trim()) && !/^(\/|https?:|#|\.|[a-z-]+\/)/.test(s.trim());

function attributeName(node) {
  for (let p = node.parent; p; p = p.parent) {
    if (ts.isJsxAttribute(p)) return p.name.getText();
    if (ts.isJsxElement(p) || ts.isJsxSelfClosingElement(p) || ts.isJsxFragment(p)) return null;
  }
  return null;
}

function insideJsx(node) {
  for (let p = node.parent; p; p = p.parent) {
    if (ts.isJsxExpression(p)) return true;
    if (ts.isFunctionLike(p) && !ts.isArrowFunction(p)) return false;
  }
  return false;
}

for (const file of process.argv.slice(2)) {
  const source = fs.readFileSync(file, 'utf8');
  const sf = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  const edits = [];
  const visit = node => {
    if (ts.isJsxText(node)) {
      const raw = node.getText();
      const text = raw.trim();
      if (text && /[A-Za-z]/.test(text)) {
        const start = node.getStart() + raw.indexOf(text);
        edits.push([start, start + text.length, `{tr(${JSON.stringify(text.replace(/\s+/g, ' '))})}`]);
      }
    } else if (ts.isStringLiteral(node) && looksLikeText(node.text)) {
      const attr = attributeName(node);
      const parent = node.parent;
      if (ts.isJsxAttribute(parent) && TEXT_ATTRS.has(parent.name.getText())) {
        edits.push([node.getStart(), node.getEnd(), `{tr(${JSON.stringify(node.text)})}`]);
      } else if (
        !ts.isJsxAttribute(parent) &&
        (attr === null || TEXT_ATTRS.has(attr)) &&
        !SKIP_ATTRS.has(attr ?? '') &&
        insideJsx(node) &&
        (ts.isConditionalExpression(parent) && parent.condition !== node ||
          ts.isBinaryExpression(parent) && [ts.SyntaxKind.BarBarToken, ts.SyntaxKind.QuestionQuestionToken].includes(parent.operatorToken.kind) ||
          ts.isJsxExpression(parent))
      ) {
        edits.push([node.getStart(), node.getEnd(), `tr(${JSON.stringify(node.text)})`]);
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  edits.sort((a, b) => b[0] - a[0]);
  let out = source;
  for (const [s, e, r] of edits) out = out.slice(0, s) + r + out.slice(e);
  if (edits.length && !/import \{tr\b[^}]*\} from '\.\/i18n'/.test(out)) {
    out = out.replace(/^('use client';\n)/, `$1import {tr} from './i18n';\n`);
  }
  fs.writeFileSync(file, out);
  console.log(file, edits.length, 'strings wrapped');
}
