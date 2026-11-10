// Plain module (not 'use client') so the server layout can inline it.
const KEY = 'aegis-theme';

/** Runs inline in <head> before first paint so the page never flashes the wrong theme. */
export const THEME_BOOT = `(function(){try{var c=localStorage.getItem('${KEY}');}catch(e){}var d=c==='dark'||(c!=='light'&&window.matchMedia('(prefers-color-scheme: dark)').matches);document.documentElement.setAttribute('data-theme',d?'dark':'light');})();`;
