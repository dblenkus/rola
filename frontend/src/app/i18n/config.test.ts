import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { blockStorage } from '../../test/api';
import i18n, { startLanguage } from './config';
import { followLanguageChoice, storeLanguage } from './languageChoice';

let stop = () => {};

beforeEach(() => {
  localStorage.clear();
});

afterEach(() => {
  stop();
  stop = () => {};
  vi.restoreAllMocks();
  localStorage.clear();
  // No choice, and jsdom's English again.
  followLanguageChoice(undefined);
});

function browserLanguages(languages: string[]) {
  vi.spyOn(navigator, 'languages', 'get').mockReturnValue(languages);
}

function browserLanguagesChange(languages: string[]) {
  browserLanguages(languages);
  window.dispatchEvent(new Event('languagechange'));
}

function otherTab(key: string | null, newValue: string | null) {
  window.dispatchEvent(
    new StorageEvent('storage', { key, newValue, storageArea: localStorage }),
  );
}

it('starts in English, as jsdom reports, and marks the document so', () => {
  expect(i18n.resolvedLanguage).toBe('en');
  expect(document.documentElement.lang).toBe('en');
});

it('marks the document with the language the interface changes to', async () => {
  await i18n.changeLanguage('sl');
  expect(document.documentElement.lang).toBe('sl');
  await i18n.changeLanguage('en');
  expect(document.documentElement.lang).toBe('en');
});

it('falls back to English', () => {
  expect(i18n.options.fallbackLng).toEqual(['en']);
});

describe('the detected language', () => {
  it("follows the browser's languages and is never stored", async () => {
    browserLanguages(['sl-SI']);
    // Detects the language as init does at the first load.
    await i18n.changeLanguage();
    stop = startLanguage();
    expect(i18n.resolvedLanguage).toBe('sl');
    expect(document.documentElement.lang).toBe('sl');
    expect({ ...localStorage }).toEqual({});
  });

  // A regional language counts as its base language in the browser's order,
  // so a later exact match does not win over it.
  it.each([
    [['sl-SI', 'en'], 'sl'],
    [['en-US', 'sl'], 'en'],
    [['de-DE', 'sl-SI', 'en'], 'sl'],
    [['de'], 'en'],
  ])('takes the first supported of %j', async (languages, language) => {
    browserLanguages(languages);
    await i18n.changeLanguage();
    expect(i18n.resolvedLanguage).toBe(language);
    expect(document.documentElement.lang).toBe(language);
  });

  it('gives way to a stored choice', async () => {
    localStorage.setItem('rola.language', 'sl');
    await i18n.changeLanguage();
    stop = startLanguage();
    expect(i18n.resolvedLanguage).toBe('sl');

    localStorage.setItem('rola.language', 'en');
    browserLanguages(['sl-SI']);
    await i18n.changeLanguage();
    expect(i18n.resolvedLanguage).toBe('en');
  });

  it('ignores the legacy key and removes it on start', async () => {
    localStorage.setItem('lang', 'sl');
    await i18n.changeLanguage();
    expect(i18n.resolvedLanguage).toBe('en');
    stop = startLanguage();
    expect(localStorage.getItem('lang')).toBeNull();
  });
});

describe("a change of the browser's languages", () => {
  it('is followed without a choice', () => {
    stop = startLanguage();
    browserLanguagesChange(['sl-SI']);
    expect(i18n.resolvedLanguage).toBe('sl');
    expect(document.documentElement.lang).toBe('sl');
    browserLanguagesChange(['en-GB']);
    expect(i18n.resolvedLanguage).toBe('en');
    expect({ ...localStorage }).toEqual({});
  });

  it('is ignored with a stored choice', () => {
    localStorage.setItem('rola.language', 'en');
    stop = startLanguage();
    browserLanguagesChange(['sl-SI']);
    expect(i18n.resolvedLanguage).toBe('en');
  });

  it('is ignored after a click', () => {
    stop = startLanguage();
    storeLanguage('en');
    browserLanguagesChange(['sl-SI']);
    expect(i18n.resolvedLanguage).toBe('en');
    expect(localStorage.getItem('rola.language')).toBe('en');
  });

  it('is no longer followed once stopped', () => {
    stop = startLanguage();
    stop();
    browserLanguagesChange(['sl-SI']);
    expect(i18n.resolvedLanguage).toBe('en');
  });
});

describe('another tab', () => {
  it('passes its choice to this page', () => {
    stop = startLanguage();
    otherTab('rola.language', 'sl');
    expect(i18n.resolvedLanguage).toBe('sl');
    expect(document.documentElement.lang).toBe('sl');
    // The choice holds against the browser's languages.
    browserLanguagesChange(['en-GB']);
    expect(i18n.resolvedLanguage).toBe('sl');
  });

  it('detects the language again when it removes the choice', () => {
    storeLanguage('sl');
    stop = startLanguage();
    browserLanguages(['en-GB']);
    localStorage.removeItem('rola.language');
    otherTab('rola.language', null);
    expect(i18n.resolvedLanguage).toBe('en');
    // Without a choice, this page follows the browser again.
    browserLanguagesChange(['sl-SI']);
    expect(i18n.resolvedLanguage).toBe('sl');
  });

  it('detects the language again when it clears the storage', () => {
    storeLanguage('sl');
    stop = startLanguage();
    localStorage.clear();
    otherTab(null, null);
    expect(i18n.resolvedLanguage).toBe('en');
  });

  it('is ignored for other keys, unknown values and session storage', () => {
    stop = startLanguage();
    otherTab('lang', 'sl');
    otherTab('rola.language', 'de');
    window.dispatchEvent(
      new StorageEvent('storage', {
        key: 'rola.language',
        newValue: 'sl',
        storageArea: sessionStorage,
      }),
    );
    expect(i18n.resolvedLanguage).toBe('en');
  });

  it('is no longer followed once stopped', () => {
    stop = startLanguage();
    stop();
    otherTab('rola.language', 'sl');
    expect(i18n.resolvedLanguage).toBe('en');
  });
});

describe('with blocked storage', () => {
  it("starts and keeps a click for this page against the browser's languages", () => {
    blockStorage();
    expect(() => {
      stop = startLanguage();
    }).not.toThrow();
    expect(() => storeLanguage('sl')).not.toThrow();
    expect(i18n.resolvedLanguage).toBe('sl');
    expect(document.documentElement.lang).toBe('sl');
    browserLanguagesChange(['en-GB']);
    expect(i18n.resolvedLanguage).toBe('sl');
  });
});
