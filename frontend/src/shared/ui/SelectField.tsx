import {
  Button as AriaButton,
  Label,
  ListBox,
  ListBoxItem,
  Popover,
  Select,
  SelectValue,
  type Key,
} from 'react-aria-components';
import Icon from './Icon';
import './SelectField.css';

export interface SelectOption {
  id: string;
  label: string;
}

interface SelectFieldProps {
  // Names the field.
  label: string;
  // The id of the chosen option, which must be one of the options.
  value: string;
  options: readonly SelectOption[];
  // Reports the id of a newly chosen option.
  onChange: (value: string) => void;
}

// The list's tallest height; a longer list scrolls. React Aria writes the
// popover's max-height inline, so the cap goes through its prop, not CSS.
const MAX_LIST_HEIGHT = 320;

// A labelled button that shows the chosen option and opens the list of
// options under it, for a choice among a few fixed options such as a
// filter's.
export default function SelectField({
  label,
  value,
  options,
  onChange,
}: SelectFieldProps) {
  if (!options.some(({ id }) => id === value)) {
    throw new Error(`The value ${value} is not one of the options`);
  }
  const handleChange = (key: Key | null): void => {
    // A single-selection select without an empty option always has one.
    if (key !== null && String(key) !== value) onChange(String(key));
  };
  return (
    <Select
      className="rl-field ui-select"
      value={value}
      onChange={handleChange}
    >
      <Label className="rl-field__label">{label}</Label>
      <AriaButton className="rl-field__input ui-select__button">
        <SelectValue className="ui-select__value" />
        <Icon name="chevron-down" className="ui-select__chevron" />
      </AriaButton>
      <Popover
        className="ui-select__popover"
        offset={4}
        maxHeight={MAX_LIST_HEIGHT}
      >
        <ListBox className="ui-select__list" items={options}>
          {(option: SelectOption) => (
            <ListBoxItem
              className="ui-select__option body"
              id={option.id}
              textValue={option.label}
            >
              {option.label}
            </ListBoxItem>
          )}
        </ListBox>
      </Popover>
    </Select>
  );
}
