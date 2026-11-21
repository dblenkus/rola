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
// The API writes a contest's themes with the contest now. These stand in for
// the types of the removed /themes endpoint until the next commit moves the
// organizer pages to the contest's themes and removes them.
export type ContestTheme = Theme & { readonly contest: number };
export type ContestThemeRequest = Omit<Schemas['ThemeRequest'], 'id'> & {
  contest: number;
};
export type PatchedContestThemeRequest = Partial<ContestThemeRequest>;
export type JuryTheme = Schemas['JudgeTheme'];
export type Contest = Schemas['Contest'];
// Without its themes until the same commit, which sends them with the contest.
export type ContestRequest = Omit<Schemas['ContestRequest'], 'themes'>;
export type PatchedContestRequest = Schemas['PatchedContestRequest'];
export type JuryContest = Schemas['JudgeContest'];
export type JurySubmission = Schemas['JudgeSubmission'];
export type Payment = Schemas['Payment'];
export type Rating = Schemas['Rating'];
export type CurrentUser = Schemas['CurrentUser'];
