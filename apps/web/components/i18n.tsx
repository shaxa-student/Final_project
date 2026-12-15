'use client';
// Interface translations (English source strings as keys). Fixed analyzer content (finding
// titles, evidence types) is translated with trContent(); free-form AI prose is not.
import {createContext, useContext, useEffect, useSyncExternalStore} from 'react';
import {UZ} from './i18n-uz';
import {RU} from './i18n-ru';

export type Lang = 'en' | 'uz' | 'ru';
export const LANGS: {code: Lang; label: string; short: string}[] = [
  {code: 'en', label: 'English', short: 'EN'},
  {code: 'uz', label: "O'zbekcha", short: 'UZ'},
  {code: 'ru', label: 'Русский', short: 'RU'},
];
export const DICTIONARIES: Record<Exclude<Lang, 'en'>, Record<string, string>> = {uz: UZ, ru: RU};
const KEY = 'droidlens-lang';
const OLD_KEY = 'izquvar-lang'; // before the rename; read once so the chosen language is kept
let current: Lang = 'en';

for (const dictionary of Object.values(DICTIONARIES)) Object.setPrototypeOf(dictionary, null);

/** Translate an interface string; falls back to English when no translation exists. */
export function tr(text: string): string {
  return current === 'en' ? text : DICTIONARIES[current][text] ?? text;
}

// Analysis content from the backend is English evidence text built from fixed phrases. These
// templates cover titles with a variable part; dictionary keys use {n}/{x} as the slot.
const TEMPLATES: {re: RegExp; key: string}[] = [
  {
    re: /^Accessibility control combined with (\d+) device-control capabilities \(banking-trojan\/RAT pattern\)$/,
    key: 'Accessibility control combined with {n} device-control capabilities (banking-trojan/RAT pattern)',
  },
  {re: /^App protection\/analysis resistance: (.+)$/, key: 'App protection/analysis resistance: {x}'},
  {re: /^(\d+) of (\d+) checks processed$/, key: '{n} of {m} checks processed'},
];

/** Translate backend analysis text (finding titles, "Evidence type: title" lines); unknown text stays English. */
export function trContent(text: string): string {
  if (current === 'en' || !text) return text;
  const dict = DICTIONARIES[current];
  if (dict[text]) return dict[text];
  for (const t of TEMPLATES) {
    const m = text.match(t.re);
    // {n}/{x} = first number or text in the English sentence, {m} = second (word order differs by language).
    if (m && dict[t.key]) return dict[t.key].replace(/\{([nmx])\}/g, (_, k: string) => m[k === 'm' ? 2 : 1] ?? '');
  }
  const upload = /^Upload failed \(HTTP (\d+)\)\./.exec(text);
  if (upload) return tr('Upload failed. Please try again.') + ' (HTTP ' + upload[1] + ')';
  const split = text.indexOf(': ');
  if (split > 0) {
    const head = text.slice(0, split);
    const tail = text.slice(split + 2);
    const translatedTail = trContent(tail);
    if (dict[head] || translatedTail !== tail) return `${dict[head] ?? head}: ${translatedTail}`;
  }
  return text;
}

/** One sentence of the automatic assessment: English template + values (see services/ai/automatic.py). */
export type ContentPart = {t: string; p: Record<string, string | number | null | {items: string[]; sep: string}>};

/** Render assessment parts in the current language; untranslated templates fall back to English. */
export function renderParts(parts: ContentPart[]): string {
  const dict = current === 'en' ? null : DICTIONARIES[current];
  return parts
    .map(part => {
      const template = dict?.[part.t] ?? part.t;
      return template.replace(/\{(\w+)\}/g, (_, key: string) => {
        const value = part.p[key];
        if (value === null || value === undefined) return '';
        if (typeof value === 'object') return value.items.map(trContent).join(value.sep);
        return trContent(String(value));
      });
    })
    .join(' ');
}

export function currentLanguage(): Lang {
  return current;
}

export function setLanguage(lang: Lang) {
  current = lang;
}

function stored(): Lang {
  try {
    const value = localStorage.getItem(KEY) ?? localStorage.getItem(OLD_KEY);
    return value === 'uz' || value === 'ru' ? value : 'en';
  } catch {
    return 'en';
  }
}

const LangContext = createContext<{lang: Lang; set: (lang: Lang) => void}>({lang: 'en', set: () => {}});

// Browser-held language as an external store: the server snapshot is always English and the
// client snapshot is the stored choice, so React hydrates without a text mismatch.
const listeners = new Set<() => void>();
let chosen: Lang | null = null;
function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}
function snapshot(): Lang {
  return chosen ?? (chosen = stored());
}

/** Holds the language. Components that render tr() text call useLang() at the top of the tree so a change re-renders the page in place (no state is lost). */
export function LanguageProvider({children}: {children: React.ReactNode}) {
  const lang = useSyncExternalStore(subscribe, snapshot, () => 'en' as Lang);
  setLanguage(lang);
  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);
  const set = (next: Lang) => {
    chosen = next;
    try {
      localStorage.setItem(KEY, next);
      localStorage.removeItem(OLD_KEY);
    } catch {
      /* storage unavailable: the choice applies to this page view */
    }
    listeners.forEach(listener => listener());
  };
  return <LangContext.Provider value={{lang, set}}>{children}</LangContext.Provider>;
}

export function useLang() {
  return useContext(LangContext);
}

export function LanguageSwitch() {
  const {lang, set} = useContext(LangContext);
  return (
    <select className="control lang-select" aria-label={tr('Interface language')} value={lang} onChange={e => set(e.target.value as Lang)}>
      {LANGS.map(l => <option key={l.code} value={l.code}>{l.short}</option>)}
    </select>
  );
}
