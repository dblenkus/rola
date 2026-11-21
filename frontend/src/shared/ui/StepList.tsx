import { useTranslation } from 'react-i18next';
import { Button as AriaButton } from 'react-aria-components';
import './StepList.css';

interface StepListProps {
  // Names the list for assistive technology, such as "Steps".
  label: string;
  // The steps' names, in order.
  steps: readonly string[];
  // The index of the step the person is at.
  current: number;
  // Called with the index of an earlier step that the person goes back to.
  onSelect: (index: number) => void;
}

// The steps of a task done one step at a time, such as creating a contest,
// with the current one marked. An earlier step is a button that goes back
// to it; a later one is only named, since the steps before it come first.
// Phones show only the current step under "Step 2 of 4"; the DOM is the
// same at every width.
export default function StepList({
  label,
  steps,
  current,
  onSelect,
}: StepListProps) {
  const { t } = useTranslation();
  if (!Number.isInteger(current) || current < 0 || current >= steps.length) {
    throw new Error(
      `StepList: current must be a step's index below ${steps.length}, not ${current}`,
    );
  }
  return (
    <nav className="ui-steps" aria-label={label}>
      <p className="ui-steps__count small">
        {t('ui_step_count', { current: current + 1, total: steps.length })}
      </p>
      <ol className="ui-steps__list">
        {steps.map((name, index) => {
          const marker = (
            <span className="ui-steps__number" aria-hidden="true">
              {index + 1}
            </span>
          );
          const text = <span className="ui-steps__name">{name}</span>;
          if (index < current) {
            return (
              <li key={name} className="ui-steps__step ui-steps__step--done">
                <AriaButton
                  className="ui-steps__button"
                  onPress={() => onSelect(index)}
                >
                  {marker}
                  {text}
                </AriaButton>
              </li>
            );
          }
          return (
            <li
              key={name}
              className={
                index === current
                  ? 'ui-steps__step ui-steps__step--current'
                  : 'ui-steps__step'
              }
              {...(index === current && { 'aria-current': 'step' as const })}
            >
              <span className="ui-steps__item">
                {marker}
                {text}
              </span>
            </li>
          );
        })}
      </ol>
    </nav>
  );
}
