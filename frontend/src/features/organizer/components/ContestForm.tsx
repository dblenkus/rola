import axios from 'axios';
import { useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';

import { formErrors, requestError } from '../../../shared/api/errors';
import type { Contest, PatchedContestRequest } from '../../../shared/api/types';
import useLeaveWarning from '../../../shared/hooks/useLeaveWarning';
import Button, { ButtonBar } from '../../../shared/ui/Button';
import Message from '../../../shared/ui/Message';
import {
  changedContestFields,
  contestDraft,
  contestDraftFields,
  editableContestFields,
  keepLaterChanges,
  photoLimitFigures,
  validateContestChanges,
  type ContestDraft,
  type ContestDraftErrors,
  type ContestDraftField,
} from '../contestRules';
import {
  splitFormErrors,
  withoutFields,
  type SplitFormErrors,
} from '../formErrors';
import type { Stage } from '../stage';
import ContestFields from './ContestFields';
import './ContestForm.css';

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
      case 'max_file_size':
      case 'min_long_edge':
      case 'max_long_edge':
      case 'min_short_edge':
        changes[field] = draft[field];
        break;
      default:
        changes[field] = draft[field];
    }
  }
  return changes;
}

interface ContestFormProps {
  contest: Contest;
  stage: Stage;
  // Sends the changes. A save passes the server's answer in as the new
  // contest before it resolves.
  onSave: (changes: PatchedContestRequest) => Promise<void>;
}

// A stored contest's basics, dates and entrant details in the stage it is
// in: the form shows its values, keeps what the stage has frozen from
// changing, and sends only the fields that changed. The form checks the
// server's rules first, in the interface's language, and then shows what
// the server still refuses: a refused value (400) at its field and any
// other failure above the Save button. The answer to the form's save
// replaces its values, except those changed after the save was sent; a new
// contest from another tab's save leaves every changed value as it is. The
// browser asks before it leaves the page while a value is unsaved.
export default function ContestForm({
  contest,
  stage,
  onSave,
}: ContestFormProps) {
  const { t } = useTranslation();
  const [draft, setDraft] = useState(() => contestDraft(contest));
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
    if (sentDraft === null) {
      // Another tab's save: the fields changed here keep their changes,
      // and their messages still apply.
      setDraft(
        keepLaterChanges(
          contestDraft(contest),
          contestDraft(shownContest),
          draft,
        ),
      );
    } else {
      setDraft(keepLaterChanges(contestDraft(contest), sentDraft, draft));
      setSentDraft(null);
      setClientErrors({});
      setServerErrors({});
      setNothingToSave(false);
    }
  }

  const editable = editableContestFields(stage);
  useLeaveWarning(
    changedContestFields(contestDraft(contest), draft).length > 0,
  );

  const fieldError = (field: ContestDraftField): string | null => {
    const key = clientErrors[field];
    if (key !== undefined) return t(key, photoLimitFigures(draft));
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

  const handleSubmit = async (event: FormEvent): Promise<void> => {
    event.preventDefault();
    if (saving) return;
    const stored = contestDraft(contest);
    const errors = validateContestChanges(stored, draft, new Date());
    setServerErrors({});
    setClientErrors(errors);
    if (Object.keys(errors).length) return;
    const changed = changedContestFields(stored, draft);
    if (changed.length === 0) {
      setNothingToSave(true);
      return;
    }
    setSaving(true);
    setSentDraft(draft);
    try {
      await onSave(contestChanges(draft, changed));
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

  // A field's own error is not announced and may be scrolled out of view,
  // so any marked field, by the form's check or the server's, is named
  // above the Save button too.
  const invalid = contestDraftFields.some(
    (field) => fieldError(field) !== null,
  );
  const otherErrors = serverErrors.non_field_errors ?? [];

  return (
    <form className="organizer-form" onSubmit={handleSubmit} noValidate>
      <ContestFields
        draft={draft}
        error={fieldError}
        frozen={(field) => !editable.has(field)}
        headingLevel={2}
        onChange={change}
      />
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
        <Button type="submit" variant="primary" size="large" inert={saving}>
          {t('organizer_save')}
        </Button>
      </ButtonBar>
    </form>
  );
}
