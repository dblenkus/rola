import { getLocalTimeZone } from '@internationalized/date';
import { useId } from 'react';
import { useTranslation } from 'react-i18next';

import Checkbox from '../../../shared/ui/Checkbox';
import DateTimeField from '../../../shared/ui/DateTimeField';
import Message from '../../../shared/ui/Message';
import NumberField from '../../../shared/ui/NumberField';
import TextField from '../../../shared/ui/TextField';
import { maxFileMegabytes, maxLongEdge, megabyte } from '../../upload';
import {
  dateFields,
  entrantFields,
  photoLimitFields,
  type ContestDraft,
  type ContestDraftField,
  type DateField,
} from '../contestRules';
import './ContestFields.css';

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

// A file size in bytes as the form shows it, in MB to one decimal.
function megabytes(bytes: number | null): number | null {
  return bytes === null ? null : Math.round((bytes / megabyte) * 10) / 10;
}

interface ContestFieldsProps {
  draft: ContestDraft;
  // The message of the field's problem, or null.
  error: (field: ContestDraftField) => string | null;
  // The fields that the stage of a stored contest keeps from changing; a
  // new contest has none.
  frozen?: (field: ContestDraftField) => boolean;
  // The level of the sections' headings, under the heading they sit in.
  headingLevel: 2 | 3;
  onChange: (changes: Partial<ContestDraft>) => void;
}

// A contest's basics, dates, entrant details and photograph limits, each in
// a section under its heading. A frozen date is read-only with the reason,
// frozen entrant details are disabled, and frozen limits are read-only under
// a note. The entrant checkboxes have no place for an error of their own, so
// the section's message shows theirs. The file size is entered in MB with
// one decimal and kept in bytes; a stored size that is no whole tenth of a
// MB keeps its bytes until the organizer types another figure.
export default function ContestFields({
  draft,
  error,
  frozen = () => false,
  headingLevel,
  onChange,
}: ContestFieldsProps) {
  const { t } = useTranslation();
  const id = useId();
  const Heading = headingLevel === 2 ? 'h2' : 'h3';
  const entrantsFrozen = entrantFields.some(frozen);
  const limitsFrozen = photoLimitFields.some(frozen);
  const shownMegabytes = megabytes(draft.max_file_size);

  const changeVisible = (
    required: keyof typeof visibleFlag,
    visible: boolean,
  ): void =>
    // Only an asked-for detail can be required.
    onChange(
      visible
        ? { [visibleFlag[required]]: true }
        : { [visibleFlag[required]]: false, [required]: false },
    );

  const entrantErrors = entrantFields
    .map(error)
    .filter((message) => message !== null);

  return (
    <div className="organizer-fields">
      <section
        className="organizer-fields__section organizer-fields__section--basics"
        aria-labelledby={`${id}-basics`}
      >
        <div className="rl-section-head">
          <Heading id={`${id}-basics`} className="rl-section-head__title h4">
            {t('organizer_section_basics')}
          </Heading>
        </div>
        <div className="organizer-fields__fields">
          <TextField
            name="title"
            label={t('organizer_title')}
            value={draft.title}
            error={error('title')}
            required
            onChange={({ value }) => onChange({ title: value })}
          />
          <TextField
            name="description"
            label={t('organizer_description')}
            value={draft.description}
            error={error('description')}
            rows={4}
            onChange={({ value }) => onChange({ description: value })}
          />
        </div>
      </section>

      <section
        className="organizer-fields__section organizer-fields__section--dates"
        aria-labelledby={`${id}-dates`}
      >
        <div className="rl-section-head">
          <Heading id={`${id}-dates`} className="rl-section-head__title h4">
            {t('organizer_section_dates')}
          </Heading>
        </div>
        <p className="organizer-fields__note small">
          {t('organizer_time_zone_note', { zone: getLocalTimeZone() })}
        </p>
        <div className="organizer-fields__fields">
          {dateFields.map((field) => (
            <DateTimeField
              key={field}
              name={field}
              label={t(`organizer_${field}`)}
              value={draft[field]}
              error={error(field)}
              required
              {...(frozen(field) && {
                readOnly: true,
                description: t(frozenDateReasons[field]),
              })}
              onChange={({ value }) => onChange({ [field]: value })}
            />
          ))}
        </div>
      </section>

      <section
        className="organizer-fields__section organizer-fields__section--entrants"
        aria-labelledby={`${id}-entrants`}
      >
        <div className="rl-section-head">
          <Heading id={`${id}-entrants`} className="rl-section-head__title h4">
            {t('organizer_section_entrants')}
          </Heading>
        </div>
        {entrantsFrozen && (
          <p className="organizer-fields__note small">
            {t('organizer_frozen_entrants')}
          </p>
        )}
        <div className="organizer-fields__choices">
          <div className="organizer-fields__choice">
            <Checkbox
              label={t('organizer_date_of_birth_required')}
              isSelected={draft.date_of_birth_required}
              isDisabled={entrantsFrozen}
              onChange={(selected) =>
                onChange({ date_of_birth_required: selected })
              }
            />
          </div>
          <div className="organizer-fields__choice organizer-fields__pair">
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
              onChange={(selected) => onChange({ club_required: selected })}
            />
          </div>
          <div className="organizer-fields__choice organizer-fields__pair">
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
              onChange={(selected) => onChange({ school_required: selected })}
            />
          </div>
        </div>
        {entrantErrors.length > 0 && (
          <div className="organizer-fields__message">
            <Message severity="error">{entrantErrors.join(' ')}</Message>
          </div>
        )}
      </section>

      <section
        className="organizer-fields__section organizer-fields__section--photos"
        aria-labelledby={`${id}-photos`}
      >
        <div className="rl-section-head">
          <Heading id={`${id}-photos`} className="rl-section-head__title h4">
            {t('organizer_section_photos')}
          </Heading>
        </div>
        {limitsFrozen && (
          <p className="organizer-fields__note small">
            {t('organizer_frozen_photos')}
          </p>
        )}
        <div className="organizer-fields__fields">
          <NumberField
            name="max_file_size"
            label={t('organizer_max_file_size')}
            value={shownMegabytes}
            error={error('max_file_size')}
            minValue={0.1}
            fractionDigits={1}
            readOnly={limitsFrozen}
            description={t('organizer_max_file_size_hint', {
              size: maxFileMegabytes,
            })}
            onChange={({ value }) => {
              if (value === shownMegabytes) return;
              onChange({
                max_file_size:
                  value === null ? null : Math.round(value * megabyte),
              });
            }}
          />
          <NumberField
            name="min_long_edge"
            label={t('organizer_min_long_edge')}
            value={draft.min_long_edge}
            error={error('min_long_edge')}
            minValue={1}
            readOnly={limitsFrozen}
            description={t('organizer_min_edge_hint')}
            onChange={({ value }) => onChange({ min_long_edge: value })}
          />
          <NumberField
            name="max_long_edge"
            label={t('organizer_max_long_edge')}
            value={draft.max_long_edge}
            error={error('max_long_edge')}
            minValue={1}
            readOnly={limitsFrozen}
            description={t('organizer_max_long_edge_hint', {
              maxEdge: maxLongEdge,
            })}
            onChange={({ value }) => onChange({ max_long_edge: value })}
          />
          <NumberField
            name="min_short_edge"
            label={t('organizer_min_short_edge')}
            value={draft.min_short_edge}
            error={error('min_short_edge')}
            minValue={1}
            readOnly={limitsFrozen}
            description={t('organizer_min_edge_hint')}
            onChange={({ value }) => onChange({ min_short_edge: value })}
          />
        </div>
      </section>
    </div>
  );
}
