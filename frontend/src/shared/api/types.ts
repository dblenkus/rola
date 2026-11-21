import type { components } from './generated-api';

type Schemas = components['schemas'];
export interface PaginatedResponse<R> {
  count: number;
  results: R[];
  next: string | null;
  previous: string | null;
}
export type BaseResource = Pick<
  Schemas['Author'],
  'id' | 'created' | 'modified'
>;
export type Image = Schemas['File'];
export type Institution = Schemas['Institution'];
export type Author = Schemas['Author'];
export type ResultsAuthor = Schemas['AuthorResults'];
export type Submission = Schemas['Submission'];
export type ResultsSubmission = Schemas['SubmissionResults'];
export type SubmissionSet = Schemas['SubmissionSet'];
export type Theme = Schemas['Theme'];
export type ThemeRequest = Schemas['ThemeRequest'];
// The API writes a contest's themes with the contest now. These stand in for
// the types of the removed /themes endpoint until the Themes tab saves its
// themes with the contest and they go.
export type ContestTheme = Theme & { readonly contest: number };
export type ContestThemeRequest = Omit<Schemas['ThemeRequest'], 'id'> & {
  contest: number;
};
export type PatchedContestThemeRequest = Partial<ContestThemeRequest>;
export type JuryTheme = Schemas['JudgeTheme'];
export type Contest = Schemas['Contest'];
export type ContestRequest = Schemas['ContestRequest'];
export type PatchedContestRequest = Schemas['PatchedContestRequest'];
export type JuryContest = Schemas['JudgeContest'];
export type JurySubmission = Schemas['JudgeSubmission'];
export type Payment = Schemas['Payment'];
export type Rating = Schemas['Rating'];
export type CurrentUser = Schemas['CurrentUser'];
