import axios from 'axios';
import { useId, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';

import { formErrors, requestError } from '../../../shared/api/errors';
import type { Contest, PatchedContestRequest } from '../../../shared/api/types';
import Button, { ButtonBar } from '../../../shared/ui/Button';
import Message from '../../../shared/ui/Message';
import SanitizedHtml from '../../../shared/ui/SanitizedHtml';
import TextField from '../../../shared/ui/TextField';
import { splitFormErrors, type SplitFormErrors } from '../formErrors';
import './ContestTexts.css';

const textFields = ['notice_html', 'confirmation_html'] as const;
type TextFieldName = (typeof textFields)[number];
type Texts = Record<TextFieldName, string>;

// The translation keys of each text: its section heading, what it is for,
// the label of its HTML, the name of its preview, and what the preview says
// while the text is empty.
const textKeys: Record<
  TextFieldName,
  {
    heading: string;
    note: string;
    label: string;
    preview: string;
    empty: string;
  }
> = {
  notice_html: {
    heading: 'organizer_notice',
    note: 'organizer_notice_note',
    label: 'organizer_notice_html',
    preview: 'organizer_notice_preview',
    empty: 'organizer_notice_empty',
  },
  confirmation_html: {
    heading: 'organizer_confirmation',
    note: 'organizer_confirmation_note',
    label: 'organizer_confirmation_html',
    preview: 'organizer_confirmation_preview',
    empty: 'organizer_confirmation_empty',
  },
};

function storedTexts(contest: Contest): Texts {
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
  const id = useId();
  const [draft, setDraft] = useState(() => storedTexts(contest));
  // The server's messages, in its language.
  const [serverErrors, setServerErrors] = useState<
    SplitFormErrors<TextFieldName>
  >({});
  // The texts that the refused save sent. A field's error is about that
  // text, so the field shows it only while it holds that text.
  const [refused, setRefused] = useState<Partial<Texts>>({});
  // The HTML that the server stored of each text that the last save sent
  // and the server changed. The field says so while it holds that HTML.
  const [cleaned, setCleaned] = useState<Partial<Texts>>({});
  const [saving, setSaving] = useState(false);
  // A Save with nothing changed sends nothing and says so.
  const [nothingToSave, setNothingToSave] = useState(false);

  const change = (field: TextFieldName, value: string): void => {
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
      const changedByServer: Partial<Texts> = {};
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

  const fieldError = (field: TextFieldName): string | null =>
    refused[field] === draft[field]
      ? (serverErrors[field]?.join(' ') ?? null)
      : null;
  // A field's own error is not announced and may be scrolled out of view,
  // so a refused text is named above the Save button too.
  const invalid = textFields.some((field) => fieldError(field) !== null);
  const otherErrors = serverErrors.non_field_errors ?? [];

  return (
    <form className="organizer-texts" onSubmit={handleSubmit} noValidate>
      {textFields.map((field) => {
        const keys = textKeys[field];
        const headingId = `${id}-${field}`;
        const previewId = `${id}-${field}-preview`;
        const html = draft[field];
        return (
          <section
            key={field}
            className="organizer-texts__section"
            aria-labelledby={headingId}
          >
            <div className="rl-section-head">
              <h2 id={headingId} className="rl-section-head__title h4">
                {t(keys.heading)}
              </h2>
            </div>
            <p className="organizer-texts__note small">{t(keys.note)}</p>
            <div className="organizer-texts__pair">
              <TextField
                name={field}
                label={t(keys.label)}
                value={html}
                error={fieldError(field)}
                rows={12}
                onChange={({ value }) => change(field, value)}
              />
              <section
                className="organizer-texts__preview"
                aria-labelledby={previewId}
              >
                <h3 id={previewId} className="rl-field__label">
                  {t(keys.preview)}
                </h3>
                <div className="organizer-texts__preview-body">
                  {html.trim() ? (
                    <SanitizedHtml html={html} />
                  ) : (
                    <p className="organizer-texts__empty small">
                      {t(keys.empty)}
                    </p>
                  )}
                </div>
              </section>
            </div>
            {cleaned[field] === html && (
              <div className="organizer-texts__message">
                <Message severity="info">{t('organizer_text_cleaned')}</Message>
              </div>
            )}
          </section>
        );
      })}

      {invalid && (
        <div className="organizer-texts__message">
          <Message severity="error">{t('organizer_fix_errors')}</Message>
        </div>
      )}
      {nothingToSave && (
        <div className="organizer-texts__message">
          <Message severity="info">{t('organizer_no_changes')}</Message>
        </div>
      )}
      {otherErrors.length > 0 && (
        <div className="organizer-texts__message">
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
