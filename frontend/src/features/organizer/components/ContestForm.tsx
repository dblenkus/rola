import { getLocalTimeZone } from '@internationalized/date';
import axios from 'axios';
import { useId, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';

import { formErrors, requestError } from '../../../shared/api/errors';
import type {
  Contest,
  ContestRequest,
  PatchedContestRequest,
} from '../../../shared/api/types';
import Button, { ButtonBar } from '../../../shared/ui/Button';
import Checkbox from '../../../shared/ui/Checkbox';
import DateTimeField from '../../../shared/ui/DateTimeField';
import Message from '../../../shared/ui/Message';
import TextField from '../../../shared/ui/TextField';
import {
  changedContestFields,
  contestDraft,
  contestDraftFields,
  dateFields,
  editableContestFields,
  entrantFields,
  keepLaterChanges,
  validateContestChanges,
  validateContestDraft,
  type ContestDraft,
  type ContestDraftErrors,
  type ContestDraftField,
  type DateField,
} from '../contestRules';
import { splitFormErrors, type SplitFormErrors } from '../formErrors';
import type { Stage } from '../stage';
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

// Why a date that the stage has frozen can no longer change.
const frozenDateReasons: Record<DateField, string> = {
  start_date: 'organizer_frozen_start_date',
  end_date: 'organizer_frozen_end_date',
  publish_date: 'organizer_frozen_publish_date',
};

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

// The values of the given fields, as the API takes them.
function contestChanges(
  draft: ContestDraft,
  fields: readonly ContestDraftField[],
): PatchedContestRequest {
  const changes: PatchedContestRequest = {};
  for (const field of fields) {
    switch (field) {
      case 'start_date':
      case 'end_date':
      case 'publish_date': {
        const value = draft[field];
        if (value === null) {
          throw new Error(`A valid change gives a moment for ${field}`);
        }
        changes[field] = value.toISOString();
        break;
      }
      case 'title':
      case 'description':
        changes[field] = draft[field];
        break;
      default:
        changes[field] = draft[field];
    }
  }
  return changes;
}

type ContestFormProps =
  | {
      // A new contest: the form starts empty and sends every field.
      contest?: never;
      stage?: never;
      onSave: (values: ContestRequest) => Promise<void>;
    }
  | {
      // A stored contest in the stage it is in: the form shows its values,
      // keeps what the stage has frozen from changing, and sends only the
      // fields that changed. A save passes the server's answer in as the new
      // contest before `onSave` resolves. A new contest replaces the form's
      // values, except those changed after the save was sent.
      contest: Contest;
      stage: Stage;
      onSave: (changes: PatchedContestRequest) => Promise<void>;
    };

// A contest's basics, dates and entrant details. The form checks the
// server's rules first, in the interface's language, and then shows what
// the server still refuses at the field it names. `onSave` sends the
// values; a rejection is shown on the form, a refused value (400) at its
// field and any other failure above the Save button.
export default function ContestForm(props: ContestFormProps) {
  const { t } = useTranslation();
  const id = useId();
  const { contest } = props;
  const [draft, setDraft] = useState(() =>
    contest === undefined ? emptyDraft : contestDraft(contest),
  );
  // The contest that the draft started from.
  const [shownContest, setShownContest] = useState(contest);
  // Translation keys from the form's own check.
  const [clientErrors, setClientErrors] = useState<ContestDraftErrors>({});
  // The server's messages, in its language.
  const [serverErrors, setServerErrors] = useState<
    SplitFormErrors<ContestDraftField>
  >({});
  const [saving, setSaving] = useState(false);
  // The draft that a save sent, until its answer arrives as a new contest
  // or the save fails. The fields stay editable during the save, and what
  // changes in them meanwhile is kept when the answer replaces the rest.
  // The answer clears it rather than the end of the save, because both can
  // reach the form in the same render.
  const [sentDraft, setSentDraft] = useState<ContestDraft | null>(null);
  // A Save with nothing changed sends nothing and says so.
  const [nothingToSave, setNothingToSave] = useState(false);
  if (contest !== shownContest) {
    setShownContest(contest);
    const stored = contest === undefined ? emptyDraft : contestDraft(contest);
    setDraft(
      sentDraft === null ? stored : keepLaterChanges(stored, sentDraft, draft),
    );
    setSentDraft(null);
    setClientErrors({});
    setServerErrors({});
    setNothingToSave(false);
  }

  const editable =
    props.stage === undefined ? null : editableContestFields(props.stage);
  const frozen = (field: ContestDraftField): boolean =>
    editable !== null && !editable.has(field);
  const entrantsFrozen = entrantFields.some(frozen);

  const fieldError = (field: ContestDraftField): string | null => {
    const key = clientErrors[field];
    if (key !== undefined) return t(key);
    return serverErrors[field]?.join(' ') ?? null;
  };

  const change = (changes: Partial<ContestDraft>): void => {
    setDraft((current) => ({ ...current, ...changes }));
    // A field's error goes once the field changes.
    const changed = contestDraftFields.filter((field) => field in changes);
    setClientErrors((errors) => withoutFields(errors, changed));
    setServerErrors((errors) => withoutFields(errors, changed));
    setNothingToSave(false);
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
    const now = new Date();
    const stored = contest === undefined ? null : contestDraft(contest);
    const errors =
      stored === null
        ? validateContestDraft(draft, now)
        : validateContestChanges(stored, draft, now);
    setServerErrors({});
    setClientErrors(errors);
    if (Object.keys(errors).length) return;
    const changed = stored === null ? [] : changedContestFields(stored, draft);
    if (stored !== null && changed.length === 0) {
      setNothingToSave(true);
      return;
    }
    setSaving(true);
    setSentDraft(draft);
    try {
      if (props.contest === undefined) {
        await props.onSave(contestRequest(draft));
      } else {
        await props.onSave(contestChanges(draft, changed));
      }
    } catch (error) {
      setSentDraft(null);
      setServerErrors(
        axios.isAxiosError(error) && error.response?.status === 400
          ? splitFormErrors(formErrors(error), contestDraftFields)
          : { non_field_errors: [requestError(error)] },
      );
    }
    setSaving(false);
  };

  // The checkboxes have no place for an error of their own; the section's
  // message shows theirs.
  const entrantErrors = entrantFields
    .map(fieldError)
    .filter((message) => message !== null);
  // A field's own error is not announced and may be scrolled out of view,
  // so any marked field, by the form's check or the server's, is named
  // above the Save button too.
  const invalid = contestDraftFields.some(
    (field) => fieldError(field) !== null,
  );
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
          {dateFields.map((field) => (
            <DateTimeField
              key={field}
              name={field}
              label={t(`organizer_${field}`)}
              value={draft[field]}
              error={fieldError(field)}
              required
              {...(frozen(field) && {
                readOnly: true,
                description: t(frozenDateReasons[field]),
              })}
              onChange={({ value }) => changeDate(field, value)}
            />
          ))}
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
        {entrantsFrozen && (
          <p className="organizer-form__note small">
            {t('organizer_frozen_entrants')}
          </p>
        )}
        <div className="organizer-form__choices">
          <Checkbox
            label={t('organizer_date_of_birth_required')}
            isSelected={draft.date_of_birth_required}
            isDisabled={entrantsFrozen}
            onChange={(selected) =>
              change({ date_of_birth_required: selected })
            }
          />
          <div className="organizer-form__pair">
            <Checkbox
              label={t('organizer_club_visible')}
              isSelected={draft.club_visible}
              isDisabled={entrantsFrozen}
              onChange={(selected) => changeVisible('club_required', selected)}
            />
            <Checkbox
              label={t('organizer_club_required')}
              isSelected={draft.club_required}
              isDisabled={entrantsFrozen || !draft.club_visible}
              onChange={(selected) => change({ club_required: selected })}
            />
          </div>
          <div className="organizer-form__pair">
            <Checkbox
              label={t('organizer_school_visible')}
              isSelected={draft.school_visible}
              isDisabled={entrantsFrozen}
              onChange={(selected) =>
                changeVisible('school_required', selected)
              }
            />
            <Checkbox
              label={t('organizer_school_required')}
              isSelected={draft.school_required}
              isDisabled={entrantsFrozen || !draft.school_visible}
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
      {nothingToSave && (
        <div className="organizer-form__message">
          <Message severity="info">{t('organizer_no_changes')}</Message>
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
