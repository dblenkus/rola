import { useId } from 'react';
import {
  NumberField as AriaNumberField,
  Input,
  Label,
} from 'react-aria-components';
import Icon from './Icon';
// The description's and the read-only field's style.
import './TextField.css';

// The change a number field reports: the field's name and the number, or
// null when the field is empty.
export interface NumberChange {
  name: string;
  value: number | null;
}

interface NumberFieldProps {
  name: string;
  label: string;
  value: number | null;
  // The message that says what is wrong and how to fix it, or null.
  error: string | null;
  // The bounds a typed number is clamped to when it is committed.
  minValue?: number;
  maxValue?: number;
  // The decimals a number may have, and the arrow keys' step: 0 for whole
  // numbers stepped by one, 1 for tenths stepped by 0.1.
  fractionDigits?: 0 | 1;
  // Announced as required and marked " *"; the form's own validation
  // enforces it, as in ComboBoxField.
  required?: boolean;
  // Shows the value without letting it change; the description says why.
  readOnly?: boolean;
  // Helper text under the field, read as its description.
  description?: string;
  // Called when a changed number is committed: on leaving the field, on
  // Enter, and on each arrow key step.
  onChange: (change: NumberChange) => void;
}

// The formats by the decimals allowed. React Aria resets the typed text when
// the format is a new object, so each is made once.
const FORMATS: Record<0 | 1, Intl.NumberFormatOptions> = {
  0: { maximumFractionDigits: 0 },
  1: { maximumFractionDigits: 1 },
};

// A number typed in the language's format, such as the number of photographs
// a theme takes: a whole number unless the field allows a decimal. A typed
// number with more decimals is rounded when it is committed.
export default function NumberField({
  name,
  label,
  value,
  error,
  minValue,
  maxValue,
  fractionDigits = 0,
  required = false,
  readOnly = false,
  description,
  onChange,
}: NumberFieldProps) {
  const id = useId();
  const descriptionId = `${id}-description`;
  const errorId = `${id}-error`;
  const describedBy =
    [description && descriptionId, error !== null && errorId]
      .filter(Boolean)
      .join(' ') || undefined;

  return (
    <AriaNumberField
      className={error === null ? 'rl-field' : 'rl-field rl-field--invalid'}
      name={name}
      // React Aria's empty value is NaN.
      value={value ?? Number.NaN}
      onChange={(number) => {
        onChange({ name, value: Number.isNaN(number) ? null : number });
      }}
      step={fractionDigits === 0 ? 1 : 0.1}
      {...(minValue === undefined ? {} : { minValue })}
      {...(maxValue === undefined ? {} : { maxValue })}
      formatOptions={FORMATS[fractionDigits]}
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
      <Input className="rl-field__input" />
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
    </AriaNumberField>
  );
}
