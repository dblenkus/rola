import { useId } from 'react';
import { useTranslation } from 'react-i18next';

import type { Contest } from '../../../shared/api/types';
import Message from '../../../shared/ui/Message';
import SanitizedHtml from '../../../shared/ui/SanitizedHtml';
import TextField from '../../../shared/ui/TextField';
import './TextFields.css';

export const textFields = ['notice_html', 'confirmation_html'] as const;
export type TextName = (typeof textFields)[number];
// A contest's texts as HTML; an empty text is none.
export type TextsDraft = Record<TextName, string>;

export const emptyTexts: TextsDraft = {
  notice_html: '',
  confirmation_html: '',
};

// The contest's texts as stored; a contest without one has an empty one.
export function storedTexts(contest: Contest): TextsDraft {
  return {
    notice_html: contest.notice_html ?? '',
    confirmation_html: contest.confirmation_html ?? '',
  };
}

// The translation keys of each text: its section heading, what it is for,
// the label of its HTML, the name of its preview, and what the preview says
// while the text is empty.
export const textKeys: Record<
  TextName,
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

interface TextFieldsProps {
  texts: TextsDraft;
  // The message of the text's problem, or null.
  error: (field: TextName) => string | null;
  // Whether the field holds the HTML that the server cleaned as it stored
  // it, which the section then says.
  cleaned?: (field: TextName) => boolean;
  // The level of the sections' headings, under the heading they sit in.
  headingLevel: 2 | 3;
  onChange: (field: TextName, value: string) => void;
}

// A contest's notice and confirmation, each in a section as HTML beside a
// live preview that is sanitized as the pages that show the text sanitize
// it.
export default function TextFields({
  texts,
  error,
  cleaned = () => false,
  headingLevel,
  onChange,
}: TextFieldsProps) {
  const { t } = useTranslation();
  const id = useId();
  const Heading = headingLevel === 2 ? 'h2' : 'h3';
  const PreviewHeading = headingLevel === 2 ? 'h3' : 'h4';

  return textFields.map((field) => {
    const keys = textKeys[field];
    const headingId = `${id}-${field}`;
    const previewId = `${id}-${field}-preview`;
    const html = texts[field];
    return (
      <section
        key={field}
        className="organizer-texts__section"
        aria-labelledby={headingId}
      >
        <div className="rl-section-head">
          <Heading id={headingId} className="rl-section-head__title h4">
            {t(keys.heading)}
          </Heading>
        </div>
        <p className="organizer-texts__note small">{t(keys.note)}</p>
        <div className="organizer-texts__pair">
          <TextField
            name={field}
            label={t(keys.label)}
            value={html}
            error={error(field)}
            rows={12}
            onChange={({ value }) => onChange(field, value)}
          />
          <section
            className="organizer-texts__preview"
            aria-labelledby={previewId}
          >
            <PreviewHeading id={previewId} className="rl-field__label">
              {t(keys.preview)}
            </PreviewHeading>
            <div className="organizer-texts__preview-body">
              {html.trim() ? (
                <SanitizedHtml html={html} />
              ) : (
                <p className="organizer-texts__empty small">{t(keys.empty)}</p>
              )}
            </div>
          </section>
        </div>
        {cleaned(field) && (
          <div className="organizer-texts__message">
            <Message severity="info">{t('organizer_text_cleaned')}</Message>
          </div>
        )}
      </section>
    );
  });
}
