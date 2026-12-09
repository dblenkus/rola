import axios from 'axios';
import { useEffect, useId, useRef, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { useNavigate } from 'react-router';

import { useAppDispatch } from '../../../app/store';
import { requestError } from '../../../shared/api/errors';
import type { ContestRequest } from '../../../shared/api/types';
import useLeaveWarning from '../../../shared/hooks/useLeaveWarning';
import Button, { ButtonBar, ButtonRow } from '../../../shared/ui/Button';
import Message from '../../../shared/ui/Message';
import Page from '../../../shared/ui/Page';
import StepList from '../../../shared/ui/StepList';
import { addNotificationSuccess } from '../../notifications';
import { createContest } from '../api';
import BackLink from '../components/BackLink';
import ContestFields from '../components/ContestFields';
import ContestReview, { type ReviewPart } from '../components/ContestReview';
import TextFields, {
  emptyTexts,
  textFields,
  type TextName,
  type TextsDraft,
} from '../components/TextFields';
import ThemeRows from '../components/ThemeRows';
import {
  changedContestFields,
  contestDraftFields,
  emptyContestDraft,
  photoLimitFigures,
  validateContestDraft,
  type ContestDraft,
  type ContestDraftErrors,
  type ContestDraftField,
} from '../contestRules';
import {
  contestWriteErrors,
  splitFormErrors,
  withoutFields,
  type SplitFormErrors,
} from '../formErrors';
import {
  checkRows,
  keptRows,
  newThemeRow,
  rowInvalid,
  themeRequests,
  withItemErrors,
  type ThemeRow,
} from '../themeRows';
import { emptyThemeDraft, themeRules } from '../themeRules';
import './NewContest.css';

// The steps, in order; the last one reviews the contest and creates it.
const steps = ['details', 'themes', 'texts', 'review'] as const;
type Step = (typeof steps)[number];

const stepKeys: Record<Step, string> = {
  details: 'organizer_tab_details',
  themes: 'organizer_tab_themes',
  texts: 'organizer_tab_texts',
  review: 'organizer_step_review',
};

// A new contest takes any theme.
const newContestRules = themeRules('upcoming');

// The contest as the API creates it, with its themes and the texts that are
// not empty.
function contestRequest(
  draft: ContestDraft,
  rows: readonly ThemeRow[],
  texts: TextsDraft,
): ContestRequest {
  const { start_date: start, end_date: end, publish_date: publish } = draft;
  if (start === null || end === null || publish === null) {
    throw new Error('A checked contest draft has all three dates');
  }
  const request: ContestRequest = {
    title: draft.title,
    description: draft.description,
    start_date: start.toISOString(),
    end_date: end.toISOString(),
    publish_date: publish.toISOString(),
    date_of_birth_required: draft.date_of_birth_required,
    club_visible: draft.club_visible,
    club_required: draft.club_required,
    school_visible: draft.school_visible,
    school_required: draft.school_required,
    max_file_size: draft.max_file_size,
    min_long_edge: draft.min_long_edge,
    max_long_edge: draft.max_long_edge,
    min_short_edge: draft.min_short_edge,
    themes: themeRequests(rows),
  };
  for (const field of textFields) {
    if (texts[field].trim()) request[field] = texts[field];
  }
  return request;
}

// Whether the organizer has entered anything that leaving would lose.
function entered(
  draft: ContestDraft,
  rows: readonly ThemeRow[],
  texts: TextsDraft,
): boolean {
  const [first, ...more] = rows;
  return (
    changedContestFields(emptyContestDraft, draft).length > 0 ||
    more.length > 0 ||
    first === undefined ||
    first.draft.title !== emptyThemeDraft.title ||
    first.draft.max_photos !== emptyThemeDraft.max_photos ||
    first.draft.is_series !== emptyThemeDraft.is_series ||
    textFields.some((field) => texts[field] !== '')
  );
}

// Creates a contest in steps: its details, its themes, its texts, and a
// review of them all, which creates the contest with one request. Each
// step checks what it can before the next, in the interface's language,
// and Back keeps every value. Nothing is sent before the review. What the
// server still refuses is shown at its field, on the first step that has
// one; any other failure above Create contest.
export default function NewContest() {
  const { t } = useTranslation();
  const dispatch = useAppDispatch();
  const navigate = useNavigate();
  const id = useId();
  const [step, setStep] = useState<Step>('details');
  const [contest, setContest] = useState(emptyContestDraft);
  // Translation keys from the steps' own checks.
  const [contestErrors, setContestErrors] = useState<ContestDraftErrors>({});
  const [themesError, setThemesError] = useState<string | null>(null);
  // The server's messages, in its language.
  const [serverErrors, setServerErrors] = useState<
    SplitFormErrors<ContestDraftField | TextName>
  >({});
  const [themesServerErrors, setThemesServerErrors] = useState<string[]>([]);
  const [rows, setRows] = useState<ThemeRow[]>(() => [newThemeRow()]);
  const [texts, setTexts] = useState(emptyTexts);
  const [saving, setSaving] = useState(false);
  // The heading of the step that the organizer moved to, to be focused.
  const heading = useRef<HTMLHeadingElement>(null);
  const moved = useRef(false);
  // An organizer who has left the page while the contest was being created
  // stays where they went.
  const mounted = useRef(false);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  useEffect(() => {
    if (!moved.current) return;
    moved.current = false;
    heading.current?.focus();
  }, [step]);
  useLeaveWarning(entered(contest, rows, texts));

  const goTo = (next: Step): void => {
    setStep(next);
    moved.current = true;
  };

  const contestError = (field: ContestDraftField): string | null => {
    const key = contestErrors[field];
    if (key !== undefined) return t(key, photoLimitFigures(contest));
    return serverErrors[field]?.join(' ') ?? null;
  };
  const textError = (field: TextName): string | null =>
    serverErrors[field]?.join(' ') ?? null;

  const changeContest = (changes: Partial<ContestDraft>): void => {
    setContest((current) => ({ ...current, ...changes }));
    // A field's error goes once the field changes.
    const changed = contestDraftFields.filter((field) => field in changes);
    setContestErrors((errors) => withoutFields(errors, changed));
    setServerErrors((errors) => withoutFields(errors, changed));
  };

  const changeRows = (
    update: (current: readonly ThemeRow[]) => ThemeRow[],
  ): void => {
    setRows(update);
    setThemesError(null);
    setThemesServerErrors([]);
  };

  const changeText = (field: TextName, value: string): void => {
    setTexts((current) => ({ ...current, [field]: value }));
    setServerErrors((errors) => withoutFields(errors, [field]));
  };

  const create = async (): Promise<void> => {
    if (saving) return;
    setSaving(true);
    setServerErrors({});
    const sent = keptRows(rows);
    try {
      const { data } = await createContest(
        contestRequest(contest, rows, texts),
      );
      dispatch(
        addNotificationSuccess(
          t('organizer_contest_created', { contest: data.title }),
        ),
      );
      // The button stays inert until the page goes, so the contest is
      // created once.
      if (mounted.current) navigate(`/organizer/contests/${data.id}`);
      return;
    } catch (error) {
      if (!(axios.isAxiosError(error) && error.response?.status === 400)) {
        setServerErrors({ non_field_errors: [requestError(error)] });
        setSaving(false);
        return;
      }
      const { fields, themes } = contestWriteErrors(error);
      const split = splitFormErrors(fields, [
        ...contestDraftFields,
        ...textFields,
      ]);
      setServerErrors(split);
      setRows((current) => withItemErrors(current, sent, themes.items));
      setThemesServerErrors(themes.list);
      // The first step that has a refused value shows it.
      if (contestDraftFields.some((field) => split[field] !== undefined)) {
        goTo('details');
      } else if (themes.items.size > 0 || themes.list.length > 0) {
        goTo('themes');
      } else if (textFields.some((field) => split[field] !== undefined)) {
        goTo('texts');
      }
    }
    setSaving(false);
  };

  const handleSubmit = (event: FormEvent): void => {
    event.preventDefault();
    switch (step) {
      case 'details': {
        const errors = validateContestDraft(contest, new Date());
        setContestErrors(errors);
        setServerErrors((current) =>
          withoutFields(current, contestDraftFields),
        );
        if (Object.keys(errors).length === 0) goTo('themes');
        break;
      }
      case 'themes': {
        const checked = checkRows(rows);
        setRows(checked.rows);
        setThemesServerErrors([]);
        const empty = keptRows(checked.rows).length === 0;
        setThemesError(empty ? 'organizer_error_themes_required' : null);
        if (checked.valid && !empty) goTo('texts');
        break;
      }
      case 'texts':
        goTo('review');
        break;
      case 'review':
        void create();
    }
  };

  const index = steps.indexOf(step);
  const previous = steps[index - 1];
  // A field's own error is not announced and may be scrolled out of view,
  // so a step with a marked field says so above its buttons too.
  const invalid =
    (step === 'details' &&
      contestDraftFields.some((field) => contestError(field) !== null)) ||
    (step === 'themes' && rows.some(rowInvalid)) ||
    (step === 'texts' && textFields.some((field) => textError(field) !== null));
  const themeMessages = [
    ...(themesError === null ? [] : [t(themesError)]),
    ...themesServerErrors,
  ];
  const otherErrors = serverErrors.non_field_errors ?? [];

  return (
    <Page
      title={t('organizer_new_contest')}
      before={
        <BackLink to="/organizer/contests">
          {t('organizer_contests_back')}
        </BackLink>
      }
    >
      <form className="organizer-new" onSubmit={handleSubmit} noValidate>
        <div className="organizer-new__steps">
          <StepList
            label={t('organizer_steps')}
            steps={steps.map((each) => t(stepKeys[each]))}
            current={index}
            onSelect={(selected) => {
              const target = steps[selected];
              if (target !== undefined) goTo(target);
            }}
          />
        </div>
        <section className="organizer-new__step" aria-labelledby={id}>
          <h2
            id={id}
            ref={heading}
            tabIndex={-1}
            className="organizer-new__heading h3"
          >
            {t(stepKeys[step])}
          </h2>
          {step === 'details' && (
            <ContestFields
              draft={contest}
              error={contestError}
              headingLevel={3}
              onChange={changeContest}
            />
          )}
          {step === 'themes' && (
            <>
              <p className="organizer-new__note small">
                {t('organizer_new_themes_note')}
              </p>
              <ThemeRows
                rows={rows}
                rules={newContestRules}
                onChange={changeRows}
              />
              {themeMessages.length > 0 && (
                <div className="organizer-new__message">
                  <Message severity="error">{themeMessages.join(' ')}</Message>
                </div>
              )}
            </>
          )}
          {step === 'texts' && (
            <>
              <p className="organizer-new__note small">
                {t('organizer_new_texts_note')}
              </p>
              <TextFields
                texts={texts}
                error={textError}
                headingLevel={3}
                onChange={changeText}
              />
            </>
          )}
          {step === 'review' && (
            <ContestReview
              contest={contest}
              themes={themeRequests(rows)}
              texts={texts}
              onEdit={(part: ReviewPart) => goTo(part)}
            />
          )}
        </section>

        {invalid && (
          <div className="organizer-new__message">
            <Message severity="error">{t('organizer_fix_errors_step')}</Message>
          </div>
        )}
        {step === 'review' && otherErrors.length > 0 && (
          <div className="organizer-new__message">
            <Message severity="error">{otherErrors.join(' ')}</Message>
          </div>
        )}
        <ButtonBar>
          <ButtonRow>
            {previous !== undefined && (
              <Button
                size="large"
                inert={saving}
                onPress={() => goTo(previous)}
              >
                {t('organizer_back')}
              </Button>
            )}
            <Button type="submit" variant="primary" size="large" inert={saving}>
              {step === 'review'
                ? t('organizer_create_contest')
                : t('organizer_next')}
            </Button>
          </ButtonRow>
        </ButtonBar>
      </form>
    </Page>
  );
}
