import axios from 'axios';
import { useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';

import { formErrors, requestError } from '../../../shared/api/errors';
import type {
  ContestThemeRequest,
  PatchedContestThemeRequest,
  Theme,
} from '../../../shared/api/types';
import Button, { ButtonRow } from '../../../shared/ui/Button';
import Checkbox from '../../../shared/ui/Checkbox';
import ConfirmDialog from '../../../shared/ui/ConfirmDialog';
import Message from '../../../shared/ui/Message';
import NumberField from '../../../shared/ui/NumberField';
import TextField from '../../../shared/ui/TextField';
import { splitFormErrors, type SplitFormErrors } from '../formErrors';
import {
  changedThemeFields,
  emptyThemeDraft,
  keepLaterThemeChanges,
  MAX_PHOTOS,
  minPhotos,
  themeDraft,
  themeDraftFields,
  validateThemeDraft,
  type ThemeDraft,
  type ThemeDraftErrors,
  type ThemeDraftField,
  type ThemeRules,
} from '../themeRules';

// A theme's fields as the API takes them, without its contest.
export type ThemeValues = Omit<ContestThemeRequest, 'contest'>;
export type ThemeChanges = Omit<PatchedContestThemeRequest, 'contest'>;

function withoutFields<
  Errors extends Partial<Record<ThemeDraftField, unknown>>,
>(errors: Errors, fields: readonly ThemeDraftField[]): Errors {
  const rest = { ...errors };
  for (const field of fields) delete rest[field];
  return rest;
}

function photosOf(draft: ThemeDraft): number {
  if (draft.max_photos === null) {
    throw new Error('A valid theme draft has a number of photographs');
  }
  return draft.max_photos;
}

function themeChanges(
  draft: ThemeDraft,
  fields: readonly ThemeDraftField[],
): ThemeChanges {
  const changes: ThemeChanges = {};
  for (const field of fields) {
    switch (field) {
      case 'title':
        changes.title = draft.title;
        break;
      case 'max_photos':
        changes.max_photos = photosOf(draft);
        break;
      case 'is_series':
        changes.is_series = draft.is_series;
    }
  }
  return changes;
}

// The server's answer to a refused save or delete: what it refused (400)
// at its field, and why it refused the whole operation (403), in its words;
// any other failure in the interface's.
function serverErrors(error: unknown): SplitFormErrors<ThemeDraftField> {
  const status = axios.isAxiosError(error) ? error.response?.status : undefined;
  return status === 400 || status === 403
    ? splitFormErrors(formErrors(error), themeDraftFields)
    : { non_field_errors: [requestError(error)] };
}

type ThemeFormProps =
  | {
      // A new theme: the row starts empty, sends every field, and empties
      // again once the theme is added, except the fields changed after the
      // add was sent.
      theme?: never;
      rules: ThemeRules;
      onSave: (values: ThemeValues) => Promise<void>;
      onDelete?: never;
    }
  | {
      // A stored theme: the row shows its values, keeps what the stage has
      // fixed from changing, and sends only the fields that changed. A save
      // passes the server's answer in as the new theme before `onSave`
      // resolves; it replaces the row's values, except those changed after
      // the save was sent. A delete removes the row.
      theme: Theme;
      rules: ThemeRules;
      onSave: (changes: ThemeChanges) => Promise<void>;
      onDelete: () => Promise<void>;
    };

// One theme of a contest, in a row of its own that saves on its own: its
// title, its number of photographs and whether it is a series. The row
// checks what it can first, in the interface's language, and then shows
// what the server still refuses: a refused value at its field, anything
// else under the fields.
export default function ThemeForm(props: ThemeFormProps) {
  const { t } = useTranslation();
  const { theme, rules } = props;
  const [draft, setDraft] = useState(() =>
    theme === undefined ? emptyThemeDraft : themeDraft(theme),
  );
  // The theme that the draft started from.
  const [shownTheme, setShownTheme] = useState(theme);
  // Translation keys from the row's own check.
  const [clientErrors, setClientErrors] = useState<ThemeDraftErrors>({});
  // The server's messages, in its language.
  const [serverMessages, setServerMessages] = useState<
    SplitFormErrors<ThemeDraftField>
  >({});
  // A save or a delete is under way.
  const [busy, setBusy] = useState(false);
  // The draft that a save sent, until its answer arrives as a new theme or
  // the save fails, as in ContestForm.
  const [sentDraft, setSentDraft] = useState<ThemeDraft | null>(null);
  const [nothingToSave, setNothingToSave] = useState(false);
  const [confirmingDelete, setConfirmingDelete] = useState(false);
  if (theme !== shownTheme) {
    setShownTheme(theme);
    const stored = theme === undefined ? emptyThemeDraft : themeDraft(theme);
    setDraft(
      sentDraft === null
        ? stored
        : keepLaterThemeChanges(stored, sentDraft, draft),
    );
    setSentDraft(null);
    setClientErrors({});
    setServerMessages({});
    setNothingToSave(false);
  }

  // A new theme takes any value; a stored one what the stage leaves open.
  const seriesEditable = theme === undefined || rules.seriesEditable;
  const photosFixed = theme !== undefined && rules.photos === 'fixed';
  const photosMin =
    theme === undefined ? 1 : minPhotos(rules, theme.max_photos);
  const photosNote =
    theme === undefined || rules.photos === 'free'
      ? undefined
      : rules.photos === 'rise'
        ? t('organizer_theme_photos_rise')
        : t('organizer_theme_photos_fixed');

  const fieldError = (field: ThemeDraftField): string | null => {
    const key = clientErrors[field];
    if (key !== undefined) return t(key);
    return serverMessages[field]?.join(' ') ?? null;
  };

  const change = (changes: Partial<ThemeDraft>): void => {
    setDraft((current) => ({ ...current, ...changes }));
    // A field's error goes once the field changes.
    const changed = themeDraftFields.filter((field) => field in changes);
    setClientErrors((errors) => withoutFields(errors, changed));
    setServerMessages((errors) => withoutFields(errors, changed));
    setNothingToSave(false);
  };

  const handleSubmit = async (event: FormEvent): Promise<void> => {
    event.preventDefault();
    if (busy) return;
    const errors = validateThemeDraft(draft);
    setServerMessages({});
    setClientErrors(errors);
    if (Object.keys(errors).length) return;
    const stored = theme === undefined ? null : themeDraft(theme);
    const changed = stored === null ? [] : changedThemeFields(stored, draft);
    if (stored !== null && changed.length === 0) {
      setNothingToSave(true);
      return;
    }
    setBusy(true);
    setSentDraft(draft);
    try {
      if (props.theme === undefined) {
        await props.onSave({
          title: draft.title,
          max_photos: photosOf(draft),
          is_series: draft.is_series,
        });
        // Empty again, except what was typed after the send.
        setDraft((current) =>
          keepLaterThemeChanges(emptyThemeDraft, draft, current),
        );
        setSentDraft(null);
      } else {
        await props.onSave(themeChanges(draft, changed));
      }
    } catch (error) {
      setSentDraft(null);
      setServerMessages(serverErrors(error));
    }
    setBusy(false);
  };

  const handleDelete = async (): Promise<void> => {
    if (props.onDelete === undefined || busy) return;
    setBusy(true);
    setClientErrors({});
    setServerMessages({});
    setNothingToSave(false);
    try {
      // On success the row goes with its theme.
      await props.onDelete();
    } catch (error) {
      setServerMessages(serverErrors(error));
      setBusy(false);
    }
  };

  // The checkbox has no place for an error of its own; the row's message
  // shows it with the server's other messages.
  const rowErrors = [
    ...(serverMessages.is_series ?? []),
    ...(serverMessages.non_field_errors ?? []),
  ];
  // A field's own error is not announced, so a marked field is also named
  // in a message that is.
  const invalid = (['title', 'max_photos'] as const).some(
    (field) => fieldError(field) !== null,
  );
  const label =
    theme === undefined
      ? t('organizer_new_theme')
      : t('organizer_theme_form', { theme: theme.title });

  return (
    <form
      className="organizer-theme"
      aria-label={label}
      onSubmit={handleSubmit}
      noValidate
    >
      <div className="organizer-theme__fields">
        <div className="organizer-theme__title">
          <TextField
            name="title"
            label={t('organizer_title')}
            value={draft.title}
            error={fieldError('title')}
            required
            onChange={({ value }) => change({ title: value })}
          />
        </div>
        <div className="organizer-theme__photos">
          <NumberField
            name="max_photos"
            label={t('organizer_theme_max_photos')}
            value={draft.max_photos}
            error={fieldError('max_photos')}
            minValue={photosMin}
            maxValue={MAX_PHOTOS}
            required
            readOnly={photosFixed}
            {...(photosNote === undefined ? {} : { description: photosNote })}
            onChange={({ value }) => change({ max_photos: value })}
          />
        </div>
        <div className="organizer-theme__series">
          <Checkbox
            label={t('organizer_theme_series')}
            isSelected={draft.is_series}
            isDisabled={!seriesEditable}
            onChange={(selected) => change({ is_series: selected })}
          />
        </div>
      </div>
      {invalid && (
        <div className="organizer-theme__message">
          <Message severity="error">{t('organizer_fix_errors')}</Message>
        </div>
      )}
      {nothingToSave && (
        <div className="organizer-theme__message">
          <Message severity="info">{t('organizer_no_changes')}</Message>
        </div>
      )}
      {rowErrors.length > 0 && (
        <div className="organizer-theme__message">
          <Message severity="error">{rowErrors.join(' ')}</Message>
        </div>
      )}
      <div className="organizer-theme__actions">
        <ButtonRow>
          {theme === undefined ? (
            <Button type="submit" variant="primary" icon="plus" inert={busy}>
              {t('organizer_add_theme')}
            </Button>
          ) : (
            <Button type="submit" variant="primary" inert={busy}>
              {t('organizer_save')}
            </Button>
          )}
          {theme !== undefined && rules.canDelete && (
            <Button
              variant="quiet"
              inert={busy}
              onPress={() => setConfirmingDelete(true)}
            >
              {t('organizer_delete')}
            </Button>
          )}
        </ButtonRow>
      </div>
      {theme !== undefined && (
        <ConfirmDialog
          title={t('organizer_delete_theme_title', { theme: theme.title })}
          open={confirmingDelete}
          onClose={() => setConfirmingDelete(false)}
          onConfirm={() => void handleDelete()}
        >
          {t('organizer_delete_theme_body')}
        </ConfirmDialog>
      )}
    </form>
  );
}
