import {
  Button as AriaButton,
  Input,
  Label,
  SearchField as AriaSearchField,
} from 'react-aria-components';
import { useTranslation } from 'react-i18next';
import Icon from './Icon';
import './SearchField.css';

interface SearchFieldProps {
  // Names the field.
  label: string;
  value: string;
  // Reports every change of the text, '' when it is cleared.
  onChange: (value: string) => void;
}

// A labelled search input with a button at its right end that clears it,
// shown while there is text. Escape clears it too. The clear button stays
// out of the tab order, as React Aria keeps it, since Escape does the same
// from the field.
export default function SearchField({
  label,
  value,
  onChange,
}: SearchFieldProps) {
  const { t } = useTranslation();
  return (
    <AriaSearchField
      className="rl-field ui-search"
      value={value}
      onChange={onChange}
    >
      <Label className="rl-field__label">{label}</Label>
      <div className="ui-search__box">
        <Input className="rl-field__input ui-search__input" />
        <AriaButton
          className="ui-search__clear"
          aria-label={t('ui_clear_search')}
        >
          <Icon name="close" />
        </AriaButton>
      </div>
    </AriaSearchField>
  );
}
