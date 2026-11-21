import { useId } from 'react';
import { useTranslation } from 'react-i18next';

import { useAppDispatch } from '../../../app/store';
import type { Contest, Theme } from '../../../shared/api/types';
import { addNotificationSuccess } from '../../notifications';
import { createTheme, deleteTheme, updateTheme } from '../api';
import type { Stage } from '../stage';
import { contestTheme, themeRules } from '../themeRules';
import ThemeForm, { type ThemeChanges, type ThemeValues } from './ThemeForm';
import './ThemeList.css';

// What the stage leaves open of the themes, said once above them; nothing
// before the start, when everything is.
const stageNotes: Record<Stage, string | null> = {
  upcoming: null,
  open: 'organizer_themes_open_note',
  judging: 'organizer_themes_closed_note',
  published: 'organizer_themes_closed_note',
};

interface ThemeListProps {
  contest: Contest;
  stage: Stage;
  // Called with a change to the contest's themes as the server stored them.
  onChange: (change: (contest: Contest) => Contest) => void;
}

// A contest's themes, a row for each that saves on its own, and a row that
// adds one for as long as the stage lets themes be added.
export default function ThemeList({
  contest,
  stage,
  onChange,
}: ThemeListProps) {
  const { t } = useTranslation();
  const dispatch = useAppDispatch();
  const id = useId();
  const rules = themeRules(stage);
  const { themes } = contest;
  const note = stageNotes[stage];

  const add = async (values: ThemeValues): Promise<void> => {
    const { data } = await createTheme({ ...values, contest: contest.id });
    const added = contestTheme(data);
    onChange((current) => ({
      ...current,
      themes: [...current.themes, added],
    }));
    dispatch(
      addNotificationSuccess(
        t('organizer_theme_added', { theme: added.title }),
      ),
    );
  };

  const save = async (theme: Theme, changes: ThemeChanges): Promise<void> => {
    const { data } = await updateTheme(theme.id, changes);
    const saved = contestTheme(data);
    onChange((current) => ({
      ...current,
      themes: current.themes.map((each) =>
        each.id === saved.id ? saved : each,
      ),
    }));
    dispatch(
      addNotificationSuccess(
        t('organizer_theme_saved', { theme: saved.title }),
      ),
    );
  };

  const remove = async (theme: Theme): Promise<void> => {
    await deleteTheme(theme.id);
    onChange((current) => ({
      ...current,
      themes: current.themes.filter((each) => each.id !== theme.id),
    }));
    dispatch(
      addNotificationSuccess(
        t('organizer_theme_deleted', { theme: theme.title }),
      ),
    );
  };

  return (
    <section className="organizer-themes" aria-labelledby={`${id}-themes`}>
      <div className="rl-section-head">
        <h2 id={`${id}-themes`} className="rl-section-head__title h4">
          {t('organizer_themes_heading', { count: themes.length })}
        </h2>
      </div>
      {note !== null && (
        <p className="organizer-themes__note small">{t(note)}</p>
      )}
      {themes.length === 0 && (
        <p className="organizer-themes__note small">
          {rules.canAdd
            ? t('organizer_themes_none_add')
            : t('organizer_themes_none')}
        </p>
      )}
      <ul className="organizer-themes__list">
        {themes.map((theme) => (
          <li key={theme.id} className="organizer-themes__item">
            <ThemeForm
              theme={theme}
              rules={rules}
              onSave={(changes) => save(theme, changes)}
              onDelete={() => remove(theme)}
            />
          </li>
        ))}
        {rules.canAdd && (
          <li className="organizer-themes__item">
            <ThemeForm rules={rules} onSave={add} />
          </li>
        )}
      </ul>
    </section>
  );
}
