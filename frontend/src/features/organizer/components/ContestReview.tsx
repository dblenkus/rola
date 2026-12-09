import { useId, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';

import Button from '../../../shared/ui/Button';
import type { ThemeRequest } from '../../../shared/api/types';
import SanitizedHtml from '../../../shared/ui/SanitizedHtml';
import { formatDateTime } from '../../../shared/utils/formatDate';
import { maxFileMegabytes, maxLongEdge, megabyte } from '../../upload';
import { dateFields, type ContestDraft } from '../contestRules';
import { textFields, textKeys, type TextsDraft } from './TextFields';
import './ContestReview.css';

// The part of a new contest that a section of the review shows, and the
// step that edits it.
export type ReviewPart = 'details' | 'themes' | 'texts';

interface ContestReviewProps {
  contest: ContestDraft;
  // The themes as the request sends them.
  themes: readonly ThemeRequest[];
  texts: TextsDraft;
  // Adds an Edit button to each section, called with the part it edits.
  // Without it the summary is read-only.
  onEdit?: (part: ReviewPart) => void;
}

// What the entrants are asked for a detail that can be required.
function detailKey(visible: boolean, required: boolean): string {
  if (required) return 'organizer_review_required';
  return visible ? 'organizer_review_optional' : 'organizer_review_not_asked';
}

// A contest's details, themes, photograph limits and texts, a section for
// each: the wizard's review of a new contest, with an Edit button that goes
// back to the step of each part, and the read-only summary on a contest's
// overview. The dates are in the browser's time zone and the interface's
// language. An unset maximum shows the hard limit it stands for, and an
// unset minimum shows none.
export default function ContestReview({
  contest,
  themes,
  texts,
  onEdit,
}: ContestReviewProps) {
  const { t, i18n } = useTranslation();
  const language = i18n.resolvedLanguage === 'sl' ? 'sl' : 'en';
  const none = (
    <span className="organizer-review__none">{t('organizer_review_none')}</span>
  );

  return (
    <div className="organizer-review">
      <ReviewSection
        part="details"
        title={t('organizer_tab_details')}
        editLabel={t('organizer_review_edit_details')}
        onEdit={onEdit && (() => onEdit('details'))}
      >
        <dl className="organizer-review__list">
          <Item term={t('organizer_title')}>{contest.title}</Item>
          <Item term={t('organizer_description')}>
            {contest.description.trim() ? (
              <span className="organizer-review__text">
                {contest.description}
              </span>
            ) : (
              none
            )}
          </Item>
          {dateFields.map((field) => {
            const value = contest[field];
            return (
              <Item key={field} term={t(`organizer_${field}`)}>
                {value === null ? none : formatDateTime(value, language)}
              </Item>
            );
          })}
          <Item term={t('organizer_review_date_of_birth')}>
            {t(
              contest.date_of_birth_required
                ? 'organizer_review_required'
                : 'organizer_review_optional',
            )}
          </Item>
          <Item term={t('organizer_review_club')}>
            {t(detailKey(contest.club_visible, contest.club_required))}
          </Item>
          <Item term={t('organizer_review_school')}>
            {t(detailKey(contest.school_visible, contest.school_required))}
          </Item>
        </dl>
      </ReviewSection>

      <ReviewSection
        part="themes"
        title={t('organizer_tab_themes')}
        editLabel={t('organizer_review_edit_themes')}
        onEdit={onEdit && (() => onEdit('themes'))}
      >
        <ul className="organizer-review__themes">
          {themes.map((theme, index) => (
            <li key={index} className="organizer-review__theme">
              <span className="organizer-review__theme-title body">
                {theme.title}
              </span>
              <span className="organizer-review__theme-facts small">
                {[
                  t('organizer_review_photos', { count: theme.max_photos }),
                  ...(theme.is_series === true
                    ? [t('organizer_theme_series')]
                    : []),
                ].join(' · ')}
              </span>
            </li>
          ))}
        </ul>
      </ReviewSection>

      <ReviewSection
        part="photos"
        title={t('organizer_section_photos')}
        editLabel={t('organizer_review_edit_photos')}
        onEdit={onEdit && (() => onEdit('details'))}
      >
        <dl className="organizer-review__list">
          <Item term={t('organizer_review_max_file_size')}>
            {t('organizer_review_megabytes', {
              size:
                (contest.max_file_size ?? maxFileMegabytes * megabyte) /
                megabyte,
            })}
          </Item>
          <Item term={t('organizer_review_min_long_edge')}>
            {contest.min_long_edge === null
              ? none
              : t('organizer_review_pixels', { value: contest.min_long_edge })}
          </Item>
          <Item term={t('organizer_review_max_long_edge')}>
            {t('organizer_review_pixels', {
              value: contest.max_long_edge ?? maxLongEdge,
            })}
          </Item>
          <Item term={t('organizer_review_min_short_edge')}>
            {contest.min_short_edge === null
              ? none
              : t('organizer_review_pixels', { value: contest.min_short_edge })}
          </Item>
        </dl>
      </ReviewSection>

      <ReviewSection
        part="texts"
        title={t('organizer_tab_texts')}
        editLabel={t('organizer_review_edit_texts')}
        onEdit={onEdit && (() => onEdit('texts'))}
      >
        <dl className="organizer-review__list">
          {textFields.map((field) => (
            <Item key={field} term={t(textKeys[field].heading)}>
              {texts[field].trim() ? (
                <div className="organizer-review__html">
                  <SanitizedHtml html={texts[field]} />
                </div>
              ) : (
                none
              )}
            </Item>
          ))}
        </dl>
      </ReviewSection>
    </div>
  );
}

function ReviewSection({
  part,
  title,
  editLabel,
  onEdit,
  children,
}: {
  // The part the section shows, which places it in the layout.
  part: ReviewPart | 'photos';
  title: string;
  // Names the Edit button for assistive technology by what it edits.
  editLabel: string;
  // Without it the section has no Edit button.
  onEdit: (() => void) | undefined;
  children: ReactNode;
}) {
  const { t } = useTranslation();
  const id = useId();
  return (
    <section
      className={`organizer-review__section organizer-review__section--${part}`}
      aria-labelledby={id}
    >
      <div className="rl-section-head">
        <h3 id={id} className="rl-section-head__title h4">
          {title}
        </h3>
        {onEdit && (
          <Button
            variant="quiet"
            size="small"
            aria-label={editLabel}
            onPress={onEdit}
          >
            {t('organizer_review_edit')}
          </Button>
        )}
      </div>
      {children}
    </section>
  );
}

function Item({ term, children }: { term: string; children: ReactNode }) {
  return (
    <div className="organizer-review__item">
      <dt className="organizer-review__term small">{term}</dt>
      <dd className="organizer-review__value body">{children}</dd>
    </div>
  );
}
