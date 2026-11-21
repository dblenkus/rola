import { useId, useState } from 'react';
import {
  fromDate,
  getLocalTimeZone,
  toZoned,
  today,
  type ZonedDateTime,
} from '@internationalized/date';
import {
  DateField as AriaDateField,
  DateInput,
  DateSegment,
  Label,
} from 'react-aria-components';
import Icon from './Icon';
import './DateField.css';
// The description's style.
import './TextField.css';

// The change a date-time field reports: the field's name and the chosen
// moment, or null for none.
export interface DateTimeChange {
  name: string;
  value: Date | null;
}

interface DateTimeFieldProps {
  name: string;
  label: string;
  // The moment, shown in the browser's time zone.
  value: Date | null;
  // The message that says what is wrong and how to fix it, or null.
  error: string | null;
  // Announced as required and marked " *"; the form's own validation
  // enforces it, as in ComboBoxField.
  required?: boolean;
  // Shows the value without letting it change, such as a date the contest's
  // stage has frozen; the description says why.
  readOnly?: boolean;
  // Helper text under the field, read as its description.
  description?: string;
  // Called with a complete moment with a four-digit year, never while a part
  // is missing; and with null when a given moment is cleared or made
  // incomplete, so the form never keeps a moment the field no longer shows.
  onChange: (change: DateTimeChange) => void;
}

function sameMoment(a: ZonedDateTime | null, b: ZonedDateTime | null): boolean {
  return a === null || b === null ? a === b : a.compare(b) === 0;
}

// A date and time to the minute, typed as segments in the order and hour
// cycle of the language (React Aria's I18nProvider, or the browser's language
// without one), in the browser's time zone, which the field does not show.
// The seconds of a given value are kept, so an unchanged value is reported
// back exactly.
export default function DateTimeField({
  name,
  label,
  value,
  error,
  required = false,
  readOnly = false,
  description,
  onChange,
}: DateTimeFieldProps) {
  const id = useId();
  const descriptionId = `${id}-description`;
  const errorId = `${id}-error`;
  const describedBy =
    [description && descriptionId, error !== null && errorId]
      .filter(Boolean)
      .join(' ') || undefined;
  const zone = getLocalTimeZone();
  const given = value === null ? null : fromDate(value, zone);
  // What the segments show. React Aria reports a moment as soon as every
  // segment has a digit, so while the year is typed it reports the years 2,
  // 20 and 200 first; the field keeps those to itself.
  const [shown, setShown] = useState(given);
  // A new value from the form replaces whatever the segments show.
  const [lastGiven, setLastGiven] = useState(given);
  if (!sameMoment(given, lastGiven)) {
    setLastGiven(given);
    setShown(given);
  }

  const report = (moment: ZonedDateTime | null): void => {
    // The form's answer to this change must not reset the segments, which
    // may hold an incomplete moment.
    setLastGiven(moment);
    onChange({ name, value: moment === null ? null : moment.toDate() });
  };

  const handleChange = (moment: ZonedDateTime | null): void => {
    setShown(moment);
    if (moment !== null && moment.year >= 1000) {
      report(moment);
    } else if (given !== null) {
      report(null);
    }
  };

  return (
    <AriaDateField
      className={error === null ? 'rl-field' : 'rl-field rl-field--invalid'}
      name={name}
      value={shown}
      // An empty field starts from today's midnight in the local zone, so a
      // typed moment is zoned like a given one.
      placeholderValue={toZoned(today(zone), zone)}
      onChange={handleChange}
      granularity="minute"
      hideTimeZone
      validationBehavior="aria"
      isRequired={required}
      isReadOnly={readOnly}
      isInvalid={error !== null}
      {...(describedBy === undefined
        ? {}
        : { 'aria-describedby': describedBy })}
    >
      <Label className="rl-field__label">
        {label}
        {required && <span aria-hidden="true"> *</span>}
      </Label>
      <DateInput className="rl-field__input ui-datefield__input">
        {(segment) => (
          <DateSegment className="ui-datefield__segment" segment={segment} />
        )}
      </DateInput>
      {description && (
        <span id={descriptionId} className="ui-field__description caption">
          {description}
        </span>
      )}
      {error !== null && (
        <span id={errorId} className="rl-field__error">
          <Icon name="alert" />
          {error}
        </span>
      )}
    </AriaDateField>
  );
}
