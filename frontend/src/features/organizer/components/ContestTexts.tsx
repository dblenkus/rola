import axios from 'axios';
import { useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';

import { formErrors, requestError } from '../../../shared/api/errors';
import type { Contest, PatchedContestRequest } from '../../../shared/api/types';
import Button, { ButtonBar } from '../../../shared/ui/Button';
import Message from '../../../shared/ui/Message';
import { splitFormErrors, type SplitFormErrors } from '../formErrors';
import TextFields, {
  textFields,
  type TextName,
  type TextsDraft,
} from './TextFields';
import './ContestTexts.css';

function storedTexts(contest: Contest): TextsDraft {
  return {
    notice_html: contest.notice_html ?? '',
    confirmation_html: contest.confirmation_html ?? '',
  };
}

interface ContestTextsProps {
  contest: Contest;
  // Sends the changes and resolves with the contest as the server stored
  // it, once that is the contest passed in.
  onSave: (changes: PatchedContestRequest) => Promise<Contest>;
}

// A contest's notice and confirmation, each as HTML beside a live preview
// that is sanitized as the pages that show the text sanitize it. The texts
// can change in every stage. The server cleans the HTML too, with a
// stricter allow-list, so after a save each field shows what the server
// stored, and says so where that differs from what was sent.
export default function ContestTexts({ contest, onSave }: ContestTextsProps) {
  const { t } = useTranslation();
  const [draft, setDraft] = useState(() => storedTexts(contest));
  // The server's messages, in its language.
  const [serverErrors, setServerErrors] = useState<SplitFormErrors<TextName>>(
    {},
  );
  // The texts that the refused save sent. A field's error is about that
  // text, so the field shows it only while it holds that text.
  const [refused, setRefused] = useState<Partial<TextsDraft>>({});
  // The HTML that the server stored of each text that the last save sent
  // and the server changed. The field says so while it holds that HTML.
  const [cleaned, setCleaned] = useState<Partial<TextsDraft>>({});
  const [saving, setSaving] = useState(false);
  // A Save with nothing changed sends nothing and says so.
  const [nothingToSave, setNothingToSave] = useState(false);

  const change = (field: TextName, value: string): void => {
    setDraft((current) => ({ ...current, [field]: value }));
    setNothingToSave(false);
  };

  const handleSubmit = async (event: FormEvent): Promise<void> => {
    event.preventDefault();
    if (saving) return;
    const stored = storedTexts(contest);
    const sent = draft;
    const changed = textFields.filter((field) => sent[field] !== stored[field]);
    setServerErrors({});
    setRefused({});
    setCleaned({});
    if (changed.length === 0) {
      setNothingToSave(true);
      return;
    }
    const changes: PatchedContestRequest = {};
    for (const field of changed) changes[field] = sent[field];
    setSaving(true);
    try {
      const saved = storedTexts(await onSave(changes));
      // The fields stay editable during the save: a field changed since it
      // was sent keeps its new text, and every other takes what the server
      // stored.
      setDraft((current) => {
        const next = { ...current };
        for (const field of textFields) {
          if (current[field] === sent[field]) next[field] = saved[field];
        }
        return next;
      });
      // The server trims a text before it cleans it, which needs no note.
      const changedByServer: Partial<TextsDraft> = {};
      for (const field of changed) {
        if (saved[field] !== sent[field].trim()) {
          changedByServer[field] = saved[field];
        }
      }
      setCleaned(changedByServer);
    } catch (error) {
      setServerErrors(
        axios.isAxiosError(error) && error.response?.status === 400
          ? splitFormErrors(formErrors(error), textFields)
          : { non_field_errors: [requestError(error)] },
      );
      setRefused(sent);
    }
    setSaving(false);
  };

  const fieldError = (field: TextName): string | null =>
    refused[field] === draft[field]
      ? (serverErrors[field]?.join(' ') ?? null)
      : null;
  // A field's own error is not announced and may be scrolled out of view,
  // so a refused text is named above the Save button too.
  const invalid = textFields.some((field) => fieldError(field) !== null);
  const otherErrors = serverErrors.non_field_errors ?? [];

  return (
    <form className="organizer-texts-form" onSubmit={handleSubmit} noValidate>
      <TextFields
        texts={draft}
        error={fieldError}
        cleaned={(field) => cleaned[field] === draft[field]}
        headingLevel={2}
        onChange={change}
      />

      {invalid && (
        <div className="organizer-texts-form__message">
          <Message severity="error">{t('organizer_fix_errors')}</Message>
        </div>
      )}
      {nothingToSave && (
        <div className="organizer-texts-form__message">
          <Message severity="info">{t('organizer_no_changes')}</Message>
        </div>
      )}
      {otherErrors.length > 0 && (
        <div className="organizer-texts-form__message">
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
