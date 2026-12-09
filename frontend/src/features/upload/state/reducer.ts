import { createSlice, isAnyOf, type PayloadAction } from '@reduxjs/toolkit';

import { Contest, SubmissionSet } from '../../../shared/api/types';
import { AuthorModel, ContestMeta, ContestModel, ThemeModel } from '../models';

import authorReducer, { authorUpdate } from './reducerAuthor';
import { imageReading, imageStore } from './reducerImage';
import { enteredAuthor, enteredThemes } from './editForm';
import { submissionUpdate } from './reducerSubmission';
import themeReducer, { themeInit } from './reducerTheme';
import { getEmptyAuthor, getEmptyContest } from './utils';
import { photoLimits } from '../utils/validate';

// The entry an edit form changes: an author's entries in the form's contest,
// saved through the author's newest submission set there.
export interface EditTarget {
  authorId: number;
  setId: number;
  // The entries as they were when the form opened. An edit saves the whole
  // entry, so a form opened on entries that have changed since, in another
  // tab for example, is another form.
  version: string;
}

export interface UploadState {
  // The contest the form belongs to; null until it is opened for one.
  contestId: number | null;
  // The account that entered it; null until it is opened.
  owner: string | null;
  // Tells this form from a later one, which an upload that finishes after
  // the form was replaced must leave alone, and is the idempotency key, a
  // UUID, of its submissions; null until it is opened.
  uploadKey: string | null;
  // The form whose upload completed, for the view that showed it.
  uploadedKey: string | null;
  // The entry the form edits; null for an upload form.
  editing: EditTarget | null;
  contest: ContestModel;
  uploading: boolean;
}

const initialState: UploadState = {
  contestId: null,
  owner: null,
  uploadKey: null,
  uploadedKey: null,
  editing: null,
  contest: getEmptyContest(),
  uploading: false,
};

const contestMeta = (contest: Contest): ContestMeta => ({
  title: contest.title,
  description: contest.description ?? '',
  noticeHtml: contest.notice_html ?? '',
  headerImage: contest.header_image ?? null,
  endDate: contest.end_date,
  dateOfBirthRequired: contest.date_of_birth_required ?? false,
  clubVisible: contest.club_visible ?? false,
  clubRequired: contest.club_required ?? false,
  schoolVisible: contest.school_visible ?? false,
  schoolRequired: contest.school_required ?? false,
  photoLimits: photoLimits(contest),
});

// Whether a theme asks for as many submissions of as many photographs as
// before, so that what was entered for it still fits.
const sameSubmissions = (kept: ThemeModel, fresh: ThemeModel): boolean =>
  kept.submissions.length === fresh.submissions.length &&
  kept.submissions.every((submission, index) => {
    const meta = fresh.submissions[index]?.meta;
    return (
      meta !== undefined &&
      submission.meta.imageNumber === meta.imageNumber &&
      submission.meta.isSeries === meta.isSeries
    );
  });

const sameTarget = (
  kept: EditTarget | null,
  opened: EditTarget | null,
): boolean =>
  kept === null || opened === null
    ? kept === opened
    : kept.authorId === opened.authorId &&
      kept.setId === opened.setId &&
      kept.version === opened.version;

// What the server last changed about the sets, their author and their
// submissions; an edit changes the modification time of every submission it
// keeps, and adds or removes ids.
const entriesVersion = (sets: SubmissionSet[]): string =>
  JSON.stringify(
    [...sets]
      .sort((a, b) => a.id - b.id)
      .map((set) => [
        set.id,
        set.modified,
        set.author.id,
        set.author.modified,
        set.submissions.map((submission) => [
          submission.id,
          submission.modified,
          submission.files.map(({ id }) => id),
        ]),
      ]),
  );

interface OpenedForm {
  contest: Contest;
  owner: string;
  uploadKey: string;
  editing: EditTarget | null;
  // What a new form starts with.
  author: AuthorModel;
  themes: ThemeModel[];
}

// The form opened for a contest and account, as an upload or as an edit of
// one entry. The form is opened again after a forced re-login, for example;
// it keeps what was entered for the same contest, account and purpose until
// it is submitted. Another account on this device, another entry, or the
// other purpose starts a new form.
const openForm = (
  state: UploadState,
  { contest, owner, uploadKey, editing, author, themes }: OpenedForm,
): UploadState => {
  if (
    state.contestId === contest.id &&
    state.owner === owner &&
    sameTarget(state.editing, editing)
  ) {
    // The contest may have changed since the form was opened; show its
    // current fields and themes, keeping a theme's entries only while
    // they still fit it.
    return {
      ...state,
      contest: {
        ...state.contest,
        meta: contestMeta(contest),
        themes: themes.map((fresh) => {
          const kept = state.contest.themes.find(
            (theme) => theme.meta.id === fresh.meta.id,
          );
          return kept && sameSubmissions(kept, fresh)
            ? { ...kept, meta: fresh.meta }
            : fresh;
        }),
      },
    };
  }
  return {
    ...initialState,
    contestId: contest.id,
    owner,
    uploadKey,
    editing,
    contest: {
      ...getEmptyContest(),
      meta: contestMeta(contest),
      author,
      themes,
    },
  };
};

const uploadSlice = createSlice({
  name: 'upload',
  initialState,
  reducers: {
    uploadInit: {
      reducer: (
        state,
        action: PayloadAction<{
          contest: Contest;
          owner: string;
          uploadKey: string;
        }>,
      ) => {
        const { contest, owner, uploadKey } = action.payload;
        const themes = contest.themes.map((theme) =>
          themeReducer(undefined, themeInit(theme)),
        );
        return openForm(state, {
          contest,
          owner,
          uploadKey,
          editing: null,
          author: getEmptyAuthor(),
          themes,
        });
      },
      prepare: (contest: Contest, owner: string) => ({
        payload: { contest, owner, uploadKey: crypto.randomUUID() },
      }),
    },
    // Opens the form on an author's entries in the contest, given as all of
    // the author's submission sets there.
    uploadEdit: {
      reducer: (
        state,
        action: PayloadAction<{
          contest: Contest;
          owner: string;
          uploadKey: string;
          sets: SubmissionSet[];
        }>,
      ) => {
        const { contest, owner, uploadKey, sets } = action.payload;
        const newest = sets.reduce<SubmissionSet | undefined>(
          (found, set) => (found && found.id > set.id ? found : set),
          undefined,
        );
        if (!newest) {
          throw new Error('An edit form needs a submission set');
        }
        const themes = enteredThemes(
          contest.themes.map((theme) =>
            themeReducer(undefined, themeInit(theme)),
          ),
          sets.flatMap(({ submissions }) => submissions),
        );
        return openForm(state, {
          contest,
          owner,
          uploadKey,
          editing: {
            authorId: newest.author.id,
            setId: newest.id,
            version: entriesVersion(sets),
          },
          author: enteredAuthor(newest.author),
          themes,
        });
      },
      prepare: (contest: Contest, owner: string, sets: SubmissionSet[]) => ({
        payload: { contest, owner, uploadKey: crypto.randomUUID(), sets },
      }),
    },
    uploadSetContest: (state, action: PayloadAction<ContestModel>) => ({
      ...state,
      contest: action.payload,
    }),
    uploadReset: () => initialState,
    uploadComplete: {
      reducer: (state, action: PayloadAction<{ uploadKey: string }>) => {
        // The upload may finish after another form replaced this one.
        if (action.payload.uploadKey !== state.uploadKey) {
          return state;
        }
        return { ...initialState, uploadedKey: action.payload.uploadKey };
      },
      prepare: (uploadKey: string) => ({ payload: { uploadKey } }),
    },
    uploadSetUploading: (state) => ({ ...state, uploading: true }),
    uploadUnsetUploading: (state) => ({ ...state, uploading: false }),
  },
  extraReducers: (builder) => {
    builder
      .addCase(authorUpdate, (state, action) => ({
        ...state,
        contest: {
          ...state.contest,
          author: authorReducer(state.contest.author, action),
        },
      }))
      .addMatcher(
        isAnyOf(submissionUpdate, imageStore, imageReading),
        (state, action) => ({
          ...state,
          contest: {
            ...state.contest,
            themes: state.contest.themes.map((theme) => {
              return theme.meta.id === action.meta.themeId
                ? themeReducer(theme, action)
                : theme;
            }),
          },
        }),
      );
  },
});

export const {
  uploadInit,
  uploadEdit,
  uploadSetContest,
  uploadReset,
  uploadComplete,
  uploadSetUploading,
  uploadUnsetUploading,
} = uploadSlice.actions;
export default uploadSlice.reducer;
