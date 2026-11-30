import i18n from 'i18next';

// The interface language that a click or the signed-in account chose,
// remembered in this browser. Without a choice the interface follows the
// browser's languages, which can change, so a detected language is never
// stored.
//
// An installed service worker can serve an older bundle to this browser, and
// that bundle reads the same key, so the key and its two stored values never
// change.
export type Language = 'en' | 'sl';

export const languageKey = 'rola.language';

export function isLanguage(value: unknown): value is Language {
  return value === 'en' || value === 'sl';
}

// The language the interface shows. i18next resolves only to a supported
// language, so any other value is a bug.
export function shownLanguage(): Language {
  const language = i18n.resolvedLanguage;
  if (!isLanguage(language)) {
    throw new Error(`Unsupported interface language: ${String(language)}`);
  }
  return language;
}

// A browser that blocks site data throws on every access to its storage; the
// page then has no stored choice.
export function loadLanguageChoice(): Language | undefined {
  try {
    const stored = localStorage.getItem(languageKey);
    return isLanguage(stored) ? stored : undefined;
  } catch {
    return undefined;
  }
}

// The choice this page follows. It is set on start, by storeLanguage and by
// other tabs; with blocked storage it is the only record of a choice, which
// then lasts while the page is open.
let choice: Language | undefined;

export function languageChoice(): Language | undefined {
  return choice;
}

// Takes the stored choice up again, which the detector has already applied.
export function resumeLanguageChoice(): void {
  choice = loadLanguageChoice();
}

// The language that earlier versions stored under the legacy key, read once
// on start. It may be a click or a detection, so it only gives a signed-in
// account without a language the one it most likely used.
let legacy: Language | undefined;

export function legacyLanguage(): Language | undefined {
  return legacy;
}

export function keepLegacyLanguage(value: string | null): void {
  legacy = isLanguage(value) ? value : undefined;
}

// Shows the chosen language, or the detected one without a choice.
export function followLanguageChoice(language: Language | undefined): void {
  choice = language;
  // Without an argument, i18next detects the language again.
  void i18n.changeLanguage(language);
}

export function storeLanguage(language: Language): void {
  try {
    localStorage.setItem(languageKey, language);
  } catch {
    // Blocked storage keeps the choice for this page only.
  }
  followLanguageChoice(language);
}
