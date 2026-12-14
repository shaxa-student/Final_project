import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync, readdirSync} from 'node:fs';
import {UZ} from '../components/i18n-uz';
import {RU} from '../components/i18n-ru';
import {renderParts, setLanguage, tr, trContent, type ContentPart} from '../components/i18n';

function sourceKeys(): Set<string> {
  const keys = new Set<string>();
  for (const file of readdirSync('components').filter(f => f.endsWith('.tsx'))) {
    const text = readFileSync('components/' + file, 'utf8');
    for (const m of text.matchAll(/\btr\(("(?:[^"\\]|\\.)*")\)/g)) keys.add(JSON.parse(m[1]));
    for (const m of text.matchAll(/\btr\('((?:[^'\\]|\\.)*)'\)/g)) keys.add(m[1]);
  }
  keys.delete('DroidLens');
  return keys;
}

test('every interface string has an Uzbek and a Russian translation', () => {
  const missing = [...sourceKeys()].filter(k => !(k in UZ) || !(k in RU));
  assert.deepEqual(missing, []);
});

test('translations are non-empty and dictionaries have the same keys', () => {
  assert.deepEqual(Object.keys(UZ).sort(), Object.keys(RU).sort());
  for (const [k, v] of [...Object.entries(UZ), ...Object.entries(RU)]) assert.ok(v.trim(), k);
});

test('tr follows the selected language and falls back to English', () => {
  setLanguage('uz');
  assert.equal(tr('Dashboard'), 'Boshqaruv paneli');
  setLanguage('ru');
  assert.equal(tr('Malicious — do not install'), 'Вредоносное — не устанавливайте');
  assert.equal(tr('Some new untranslated text'), 'Some new untranslated text');
  setLanguage('en');
  assert.equal(tr('Dashboard'), 'Dashboard');
});

test('fixed backend finding text is translated, unknown text stays English', () => {
  setLanguage('uz');
  assert.equal(
    trContent('Independent static correlation: APK archive was deliberately malformed to hinder analysis'),
    'Mustaqil statik korrelyatsiya: Tahlilga toʻsqinlik qilish uchun APK arxivi atayin buzilgan',
  );
  setLanguage('ru');
  assert.equal(
    trContent('Accessibility control combined with 4 device-control capabilities (banking-trojan/RAT pattern)'),
    'Управление спецвозможностями вместе с 4 возможностями управления устройством (признак банковского трояна/RAT)',
  );
  assert.equal(trContent('YARA rule match: Android_Hydra_Banker'), 'Совпадение с правилом YARA: Android_Hydra_Banker');
  assert.equal(trContent('Some new analyzer sentence'), 'Some new analyzer sentence');
  setLanguage('en');
  assert.equal(trContent('YARA rule match: X'), 'YARA rule match: X');
});

test('backend finding titles in the analyzers all have translations', () => {
  const titles = new Set<string>();
  for (const dir of ['../../services/analysis']) {
    for (const file of readdirSync(dir).filter(f => f.endsWith('.py'))) {
      const text = readFileSync(`${dir}/${file}`, 'utf8');
      for (const m of text.matchAll(/"title":\s*"([^"{]{8,})"/g)) titles.add(m[1]);
    }
  }
  const missing = [...titles].filter(t => !(t in UZ) && !t.endsWith(': '));
  assert.deepEqual(missing, []);
});


test('automatic AI assessment parts render in the chosen language', () => {
  const parts: ContentPart[] = [
    {
      t: 'Independent static analysis flagged: {titles}. This finding does not rely on antivirus signatures; execution and intent remain unconfirmed.',
      p: {titles: {items: ['APK archive was deliberately malformed to hinder analysis'], sep: '; '}},
    },
    {t: 'The heuristic risk score is {score}/100.', p: {score: 100}},
  ];
  setLanguage('uz');
  assert.equal(
    renderParts(parts),
    'Mustaqil statik tahlil quyidagilarni aniqladi: Tahlilga toʻsqinlik qilish uchun APK arxivi atayin buzilgan. ' +
      'Bu xulosa antivirus imzolariga tayanmaydi; ishga tushishi va niyati tasdiqlanmagan. Evristik xavf balli: 100/100.',
  );
  setLanguage('en');
  assert.match(renderParts(parts), /^Independent static analysis flagged: APK archive/);
});

test('every AI assessment template in the backend has a translation', () => {
  const source = readFileSync('../../services/ai/automatic.py', 'utf8');
  const templates = [...source.matchAll(/part\(\s*"((?:[^"\\]|\\.)*)"/g)].map(m => m[1]);
  assert.ok(templates.length >= 20);
  const missing = templates.filter(t => !(t in UZ) || !(t in RU));
  assert.deepEqual(missing, []);
});
