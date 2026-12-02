'use client';
// Light / dark / system theme. The choice is a per-browser convenience; storage can be
// unavailable (private windows), so every access is guarded and the system theme is the fallback.
import {useEffect, useState} from 'react';
import {Monitor, Moon, Sun} from 'lucide-react';
import {tr} from './i18n';

export type ThemeChoice = 'system' | 'light' | 'dark';
const KEY = 'aegis-theme';
const ORDER: ThemeChoice[] = ['system', 'light', 'dark'];

export {THEME_BOOT} from './theme-boot';

export function resolveTheme(choice: ThemeChoice, systemDark: boolean): 'light' | 'dark' {
  return choice === 'system' ? (systemDark ? 'dark' : 'light') : choice;
}

export function nextChoice(choice: ThemeChoice): ThemeChoice {
  return ORDER[(ORDER.indexOf(choice) + 1) % ORDER.length];
}

function readChoice(): ThemeChoice {
  try {
    const value = localStorage.getItem(KEY);
    return value === 'light' || value === 'dark' ? value : 'system';
  } catch {
    return 'system';
  }
}

export function ThemeToggle() {
  // Rendered only after the client-side session check, never during server rendering.
  const [choice, setChoice] = useState<ThemeChoice>(() => (typeof window === 'undefined' ? 'system' : readChoice()));
  useEffect(() => {
    const media = window.matchMedia('(prefers-color-scheme: dark)');
    const apply = () => document.documentElement.setAttribute('data-theme', resolveTheme(choice, media.matches));
    apply();
    media.addEventListener('change', apply);
    return () => media.removeEventListener('change', apply);
  }, [choice]);
  const change = () => {
    const next = nextChoice(choice);
    setChoice(next);
    try {
      if (next === 'system') localStorage.removeItem(KEY);
      else localStorage.setItem(KEY, next);
    } catch {
      /* storage unavailable: the choice still applies for this page view */
    }
  };
  const Icon = choice === 'dark' ? Moon : choice === 'light' ? Sun : Monitor;
  const names: Record<ThemeChoice, string> = {system: tr('System'), light: tr('Light'), dark: tr('Dark')};
  const label = `${tr('Theme')}: ${names[choice]}. ${tr('Switch to')} ${names[nextChoice(choice)]}`;
  return (
    <button className="control theme-toggle" onClick={change} aria-label={label} title={label}>
      <Icon size={17} />
    </button>
  );
}
