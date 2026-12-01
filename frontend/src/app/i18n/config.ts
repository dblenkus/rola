import english from './locales/en/translations.json';
import slovenian from './locales/sl/translations.json';
import i18n from 'i18next';
import { initReactI18next } from 'react-i18next';
import LanguageDetector from 'i18next-browser-languagedetector';
import {
  followLanguageChoice,
  isLanguage,
  keepLegacyLanguage,
  languageChoice,
  languageKey,
  resumeLanguageChoice,
} from './languageChoice';

// The document's language follows the interface's, for screen readers,
// hyphenation and the browser's translation offer. Registered before init,
// which emits the detected language as the first change.
i18n.on('languageChanged', () => {
  document.documentElement.lang = i18n.resolvedLanguage ?? 'en';
});

i18n
  .use(LanguageDetector)
  .use(initReactI18next)
  .init({
    fallbackLng: 'en',
    supportedLngs: ['en', 'sl'],
    // A regional language such as 'sl-SI' counts as its base language where
    // the browser lists it, so ['sl-SI', 'en'] is Slovenian and ['en-US',
    // 'sl'] English, instead of the first exact match winning.
    nonExplicitSupportedLngs: true,
    interpolation: { escapeValue: false },
    resources: {
      en: {
        translations: english,
      },
      sl: {
        translations: slovenian,
      },
    },
    ns: ['translations'],
    defaultNS: 'translations',
    // A stored choice, else the browser's languages. Nothing is cached, so a
    // detected language is never stored and the interface keeps following
    // the browser until a choice is made.
    detection: {
      order: ['localStorage', 'navigator'],
      lookupLocalStorage: languageKey,
      caches: [],
    },
  });

// The key where earlier versions cached the detected language, which made a
// detection look like a choice. The detector never reads it; every start
// keeps its value in memory for an account without a language, and removes
// it, because an older bundle that an installed service worker still serves
// may write it again.
const legacyKey = 'lang';

// The browser's languages changed: without a choice the interface follows.
function onLanguageChange(): void {
  if (languageChoice() === undefined) followLanguageChoice(undefined);
}

// A choice made in another tab of this browser. `key` is null when that tab
// cleared the whole storage; a removed choice detects the language again.
function onStorage(event: StorageEvent): void {
  if (event.key !== languageKey && event.key !== null) return;
  try {
    if (event.storageArea !== localStorage) return;
  } catch {
    return;
  }
  const value = event.key === null ? null : event.newValue;
  if (value === null) followLanguageChoice(undefined);
  else if (isLanguage(value)) followLanguageChoice(value);
}

// Keeps and removes the legacy key, takes up the stored choice that the detector
// applied, and follows the browser's languages and the choices made in other
// tabs. main.tsx calls it once before rendering; it returns the function that
// stops following them.
export function startLanguage(): () => void {
  try {
    keepLegacyLanguage(localStorage.getItem(legacyKey));
    localStorage.removeItem(legacyKey);
  } catch {
    // Blocked storage holds no legacy key.
  }
  resumeLanguageChoice();
  window.addEventListener('languagechange', onLanguageChange);
  window.addEventListener('storage', onStorage);
  return () => {
    window.removeEventListener('languagechange', onLanguageChange);
    window.removeEventListener('storage', onStorage);
  };
}

export default i18n;
