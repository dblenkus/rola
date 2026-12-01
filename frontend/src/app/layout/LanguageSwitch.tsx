import { Fragment, useContext } from 'react';
import { useTranslation } from 'react-i18next';
import { userContext } from '../../features/auth';
import { storeLanguage, type Language } from '../i18n/languageChoice';

// Each language is named in itself, as the person who needs it reads it.
const languages = [
  { code: 'sl', short: 'SL', name: 'Slovenščina' },
  { code: 'en', short: 'EN', name: 'English' },
] as const;

// "SL / EN": both languages, the current one pressed. A click is stored in
// this browser and, when signed in, saved to the account, which every device
// and the account's emails follow.
export default function LanguageSwitch() {
  const { i18n, t } = useTranslation();
  const { isLoggedIn, saveLanguage } = useContext(userContext);
  const choose = (language: Language) => {
    storeLanguage(language);
    if (isLoggedIn()) saveLanguage(language);
  };
  return (
    <div
      className="rl-appbar__lang"
      role="group"
      aria-label={t('shell_language')}
    >
      {languages.map(({ code, short, name }, index) => (
        <Fragment key={code}>
          {index > 0 && (
            <span className="rl-appbar__lang-sep" aria-hidden="true">
              /
            </span>
          )}
          <button
            type="button"
            className="rl-appbar__lang-option shell-lang-option"
            lang={code}
            aria-label={name}
            aria-pressed={i18n.resolvedLanguage === code}
            onClick={() => choose(code)}
          >
            {short}
          </button>
        </Fragment>
      ))}
    </div>
  );
}
