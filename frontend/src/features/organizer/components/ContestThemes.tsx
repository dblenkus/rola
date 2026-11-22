import axios from 'axios';
import { useId, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';

import { requestError } from '../../../shared/api/errors';
import type { Contest, PatchedContestRequest } from '../../../shared/api/types';
import useLeaveWarning from '../../../shared/hooks/useLeaveWarning';
import Button, { ButtonBar, ButtonRow } from '../../../shared/ui/Button';
import Message from '../../../shared/ui/Message';
import { contestWriteErrors } from '../formErrors';
import type { Stage } from '../stage';
import {
  checkRows,
  keptRows,
  rowChanged,
  rowInvalid,
  storedThemeRows,
  themeRequests,
  withItemErrors,
  type ThemeRow,
} from '../themeRows';
import { themeRules } from '../themeRules';
import ThemeRows from './ThemeRows';
import './ContestThemes.css';

// What the stage leaves open of the themes, said once above them; nothing
// before the start, when everything is.
const stageNotes: Record<Stage, string | null> = {
  upcoming: null,
  open: 'organizer_themes_open_note',
  judging: 'organizer_themes_closed_note',
  published: 'organizer_themes_closed_note',
};

interface ContestThemesProps {
  contest: Contest;
  stage: Stage;
  // Sends the changes and resolves with the contest as the server stored
  // it, once that is the contest passed in.
  onSave: (changes: PatchedContestRequest) => Promise<Contest>;
}

// A contest's themes, a row for each, saved together: Save changes sends
// the whole list with one request, which adds, changes and deletes the
// themes at once, and Discard goes back to the stored themes. The rows
// offer only what the contest's stage allows. The form checks each kept
// theme first, in the interface's language, and then shows what the server
// still refuses: an item's at its row, and about the list as a whole, or
// any other failure, above the buttons. The stored themes that the answer
// to the form's save brings replace the rows.
export default function ContestThemes({
  contest,
  stage,
  onSave,
}: ContestThemesProps) {
  const { t } = useTranslation();
  const id = useId();
  const rules = themeRules(stage);
  const { themes } = contest;
  const [rows, setRows] = useState(() => storedThemeRows(themes));
  // The stored themes that the rows started from.
  const [shownThemes, setShownThemes] = useState(themes);
  // A translation key from the form's own check of the whole list.
  const [listError, setListError] = useState<string | null>(null);
  // The server's messages, in its language, about the list as a whole and
  // about anything else.
  const [serverErrors, setServerErrors] = useState<string[]>([]);
  const [saving, setSaving] = useState(false);
  // Whether a save was sent and its answer has not yet arrived as new
  // themes or failed. The answer clears it rather than the end of the save,
  // because both can reach the form in the same render.
  const [awaitingAnswer, setAwaitingAnswer] = useState(false);
  // A Save with nothing changed sends nothing and says so.
  const [nothingToSave, setNothingToSave] = useState(false);
  if (themes !== shownThemes) {
    setShownThemes(themes);
    // Only this form's save changes the themes. The answer to another
    // tab's save brings them as they were, and the rows keep their changes.
    if (awaitingAnswer) {
      setAwaitingAnswer(false);
      setRows(storedThemeRows(themes));
      setListError(null);
      setServerErrors([]);
      setNothingToSave(false);
    }
  }

  const changes = rows.filter(rowChanged).length;
  const deletions = rows.filter((row) => row.removed).length;
  useLeaveWarning(changes > 0);

  const changeRows = (
    update: (current: readonly ThemeRow[]) => ThemeRow[],
  ): void => {
    setRows(update);
    setListError(null);
    setServerErrors([]);
    setNothingToSave(false);
  };

  const discard = (): void => {
    setRows(storedThemeRows(themes));
    setListError(null);
    setServerErrors([]);
    setNothingToSave(false);
  };

  const handleSubmit = async (event: FormEvent): Promise<void> => {
    event.preventDefault();
    if (saving) return;
    setServerErrors([]);
    if (changes === 0) {
      setNothingToSave(true);
      return;
    }
    const checked = checkRows(rows);
    setRows(checked.rows);
    const sent = keptRows(checked.rows);
    const empty = sent.length === 0;
    setListError(empty ? 'organizer_error_themes_required' : null);
    if (!checked.valid || empty) return;
    setSaving(true);
    setAwaitingAnswer(true);
    try {
      // The answer replaces the rows with the stored themes.
      await onSave({ themes: themeRequests(sent) });
    } catch (error) {
      setAwaitingAnswer(false);
      if (axios.isAxiosError(error) && error.response?.status === 400) {
        const { fields, themes: refused } = contestWriteErrors(error);
        setRows((current) => withItemErrors(current, sent, refused.items));
        setServerErrors([...refused.list, ...Object.values(fields).flat()]);
      } else {
        setServerErrors([requestError(error)]);
      }
    }
    setSaving(false);
  };

  const note = stageNotes[stage];
  // A field's own error is not announced and may be scrolled out of view,
  // so a marked row is named above the buttons too.
  const invalid = rows.some(rowInvalid);
  const listErrors = [
    ...(listError === null ? [] : [t(listError)]),
    ...serverErrors,
  ];
  const status = [
    ...(changes > 0
      ? [t('organizer_unsaved_changes', { count: changes })]
      : []),
    ...(deletions > 0
      ? [t('organizer_themes_to_delete', { count: deletions })]
      : []),
  ].join(' · ');

  return (
    <form
      className="organizer-themes"
      aria-labelledby={`${id}-themes`}
      onSubmit={handleSubmit}
      noValidate
    >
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
      {/* The answer to a save replaces the rows, so they take no changes
          until it arrives. */}
      <div inert={saving}>
        <ThemeRows rows={rows} rules={rules} onChange={changeRows} />
      </div>

      {invalid && (
        <div className="organizer-themes__message">
          <Message severity="error">{t('organizer_fix_errors')}</Message>
        </div>
      )}
      {nothingToSave && (
        <div className="organizer-themes__message">
          <Message severity="info">{t('organizer_no_changes')}</Message>
        </div>
      )}
      {listErrors.length > 0 && (
        <div className="organizer-themes__message">
          <Message severity="error">{listErrors.join(' ')}</Message>
        </div>
      )}
      <ButtonBar note={status || undefined}>
        <ButtonRow>
          <Button
            size="large"
            inert={saving || changes === 0}
            onPress={discard}
          >
            {t('organizer_discard')}
          </Button>
          <Button type="submit" variant="primary" size="large" inert={saving}>
            {t('organizer_save_changes')}
          </Button>
        </ButtonRow>
      </ButtonBar>
    </form>
  );
}
