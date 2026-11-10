import {test} from 'node:test';
import assert from 'node:assert/strict';
import {nextChoice, resolveTheme} from '../components/theme';
import {THEME_BOOT} from '../components/theme-boot';

test('theme choice cycles system -> light -> dark', () => {
  assert.equal(nextChoice('system'), 'light');
  assert.equal(nextChoice('light'), 'dark');
  assert.equal(nextChoice('dark'), 'system');
});

test('system theme follows the OS; explicit choices override it', () => {
  assert.equal(resolveTheme('system', true), 'dark');
  assert.equal(resolveTheme('system', false), 'light');
  assert.equal(resolveTheme('light', true), 'light');
  assert.equal(resolveTheme('dark', false), 'dark');
});

test('boot script guards storage access and always sets a theme', () => {
  assert.match(THEME_BOOT, /try\{/);
  assert.match(THEME_BOOT, /data-theme/);
  assert.doesNotThrow(() => new Function(THEME_BOOT));
});
