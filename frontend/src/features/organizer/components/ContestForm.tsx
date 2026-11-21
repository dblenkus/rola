import { getLocalTimeZone } from '@internationalized/date';
import axios from 'axios';
import { useId, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';

import { formErrors, requestError } from '../../../shared/api/errors';
import type { ContestRequest } from '../../../shared/api/types';
import Button, { ButtonBar } from '../../../shared/ui/Button';
import Checkbox from '../../../shared/ui/Checkbox';
import DateTimeField from '../../../shared/ui/DateTimeField';
import Message from '../../../shared/ui/Message';
import TextField from '../../../shared/ui/TextField';
import {
  validateContestDraft,
  type ContestDraft,
  type ContestDraftErrors,
  type ContestDraftField,
} from '../contestRules';
import { splitFormErrors, type SplitFormErrors } from '../formErrors';
import './ContestForm.css';

const emptyDraft: ContestDraft = {
  title: '',
  description: '',
  start_date: null,
  end_date: null,
  publish_date: null,
  date_of_birth_required: false,
  club_visible: false,
  club_required: false,
  school_visible: false,
  school_required: false,
};

const draftFields: readonly ContestDraftField[] = [
  'title',
  'description',
  'start_date',
  'end_date',
  'publish_date',
  'date_of_birth_required',
  'club_visible',
  'club_required',
  'school_visible',
  'school_required',
];

// The checkboxes have no place for an error of their own; the section's
// message shows theirs.
const entrantFields: readonly ContestDraftField[] = [
  'date_of_birth_required',
  'club_visible',
  'club_required',
  'school_visible',
  'school_required',
];

type DateField = 'start_date' | 'end_date' | 'publish_date';

// The visible flag of each detail that can be required.
const visibleFlag = {
  club_required: 'club_visible',
  school_required: 'school_visible',
} as const;

function withoutFields<
  Errors extends Partial<Record<ContestDraftField, unknown>>,
>(errors: Errors, fields: readonly ContestDraftField[]): Errors {
  const rest = { ...errors };
  for (const field of fields) delete rest[field];
  return rest;
}

function contestRequest(draft: ContestDraft): ContestRequest {
  const { start_date: start, end_date: end, publish_date: publish } = draft;
  if (start === null || end === null || publish === null) {
    throw new Error('A valid contest draft has all three dates');
  }
  return {
    title: draft.title,
    description: draft.description,
    start_date: start.toISOString(),
    end_date: end.toISOString(),
    publish_date: publish.toISOString(),
    date_of_birth_required: draft.date_of_birth_required,
    club_visible: draft.club_visible,
    club_required: draft.club_required,
    school_visible: draft.school_visible,
    school_required: draft.school_required,
  };
}

interface ContestFormProps {
  // Sends the contest. A rejection is shown on the form: a refused value
  // (400) at its field, any other failure above the Save button.
  onSave: (values: ContestRequest) => Promise<void>;
}

// A new contest's basics, dates and entrant details. The form checks the
// server's rules first, in the interface's language, and then shows what
// the server still refuses at the field it names.
export default function ContestForm({ onSave }: ContestFormProps) {
  const { t } = useTranslation();
  const id = useId();
  const [draft, setDraft] = useState(emptyDraft);
  // Translation keys from the form's own check.
  const [clientErrors, setClientErrors] = useState<ContestDraftErrors>({});
  // The server's messages, in its language.
  const [serverErrors, setServerErrors] = useState<
    SplitFormErrors<ContestDraftField>
  >({});
  const [saving, setSaving] = useState(false);

  const fieldError = (field: ContestDraftField): string | null => {
    const key = clientErrors[field];
    if (key !== undefined) return t(key);
    return serverErrors[field]?.join(' ') ?? null;
  };

  const change = (changes: Partial<ContestDraft>): void => {
    setDraft((current) => ({ ...current, ...changes }));
    // A field's error goes once the field changes.
    const changed = draftFields.filter((field) => field in changes);
    setClientErrors((errors) => withoutFields(errors, changed));
    setServerErrors((errors) => withoutFields(errors, changed));
  };

  const changeDate = (field: DateField, value: Date | null): void =>
    change({ [field]: value });

  const changeVisible = (
    required: keyof typeof visibleFlag,
    visible: boolean,
  ): void =>
    // Only an asked-for detail can be required.
    change(
      visible
        ? { [visibleFlag[required]]: true }
        : { [visibleFlag[required]]: false, [required]: false },
    );

  const handleSubmit = async (event: FormEvent): Promise<void> => {
    event.preventDefault();
    if (saving) return;
    const errors = validateContestDraft(draft, new Date());
    setServerErrors({});
    setClientErrors(errors);
    if (Object.keys(errors).length) return;
    setSaving(true);
    try {
      await onSave(contestRequest(draft));
    } catch (error) {
      setServerErrors(
        axios.isAxiosError(error) && error.response?.status === 400
          ? splitFormErrors(formErrors(error), draftFields)
          : { non_field_errors: [requestError(error)] },
      );
      setSaving(false);
    }
  };

  const entrantErrors = entrantFields
    .map(fieldError)
    .filter((message) => message !== null);
  // A field's own error is not announced and may be scrolled out of view,
  // so any marked field, by the form's check or the server's, is named
  // above the Save button too.
  const invalid = draftFields.some((field) => fieldError(field) !== null);
  const otherErrors = serverErrors.non_field_errors ?? [];

  return (
    <form className="organizer-form" onSubmit={handleSubmit} noValidate>
      <section
        className="organizer-form__section"
        aria-labelledby={`${id}-basics`}
      >
        <div className="rl-section-head">
          <h2 id={`${id}-basics`} className="rl-section-head__title h4">
            {t('organizer_section_basics')}
          </h2>
        </div>
        <div className="organizer-form__fields">
          <TextField
            name="title"
            label={t('organizer_title')}
            value={draft.title}
            error={fieldError('title')}
            required
            onChange={({ value }) => change({ title: value })}
          />
          <TextField
            name="description"
            label={t('organizer_description')}
            value={draft.description}
            error={fieldError('description')}
            rows={4}
            onChange={({ value }) => change({ description: value })}
          />
        </div>
      </section>

      <section
        className="organizer-form__section"
        aria-labelledby={`${id}-dates`}
      >
        <div className="rl-section-head">
          <h2 id={`${id}-dates`} className="rl-section-head__title h4">
            {t('organizer_section_dates')}
          </h2>
        </div>
        <p className="organizer-form__note small">
          {t('organizer_time_zone_note', { zone: getLocalTimeZone() })}
        </p>
        <div className="organizer-form__fields">
          {(['start_date', 'end_date', 'publish_date'] as const).map(
            (field) => (
              <DateTimeField
                key={field}
                name={field}
                label={t(`organizer_${field}`)}
                value={draft[field]}
                error={fieldError(field)}
                required
                onChange={({ value }) => changeDate(field, value)}
              />
            ),
          )}
        </div>
      </section>

      <section
        className="organizer-form__section"
        aria-labelledby={`${id}-entrants`}
      >
        <div className="rl-section-head">
          <h2 id={`${id}-entrants`} className="rl-section-head__title h4">
            {t('organizer_section_entrants')}
          </h2>
        </div>
        <div className="organizer-form__choices">
          <Checkbox
            label={t('organizer_date_of_birth_required')}
            isSelected={draft.date_of_birth_required}
            onChange={(selected) =>
              change({ date_of_birth_required: selected })
            }
          />
          <div className="organizer-form__pair">
            <Checkbox
              label={t('organizer_club_visible')}
              isSelected={draft.club_visible}
              onChange={(selected) => changeVisible('club_required', selected)}
            />
            <Checkbox
              label={t('organizer_club_required')}
              isSelected={draft.club_required}
              isDisabled={!draft.club_visible}
              onChange={(selected) => change({ club_required: selected })}
            />
          </div>
          <div className="organizer-form__pair">
            <Checkbox
              label={t('organizer_school_visible')}
              isSelected={draft.school_visible}
              onChange={(selected) =>
                changeVisible('school_required', selected)
              }
            />
            <Checkbox
              label={t('organizer_school_required')}
              isSelected={draft.school_required}
              isDisabled={!draft.school_visible}
              onChange={(selected) => change({ school_required: selected })}
            />
          </div>
        </div>
        {entrantErrors.length > 0 && (
          <div className="organizer-form__message">
            <Message severity="error">{entrantErrors.join(' ')}</Message>
          </div>
        )}
      </section>

      {invalid && (
        <div className="organizer-form__message">
          <Message severity="error">{t('organizer_fix_errors')}</Message>
        </div>
      )}
      {otherErrors.length > 0 && (
        <div className="organizer-form__message">
          <Message severity="error">{otherErrors.join(' ')}</Message>
        </div>
      )}
      <ButtonBar>
        <Button
          type="submit"
          variant="primary"
          size="large"
          block
          inert={saving}
        >
          {t('organizer_save')}
        </Button>
      </ButtonBar>
    </form>
  );
}
