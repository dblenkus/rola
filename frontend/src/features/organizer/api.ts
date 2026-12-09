import { AxiosPromise } from 'axios';

import {
  Contest,
  ContestAuthor,
  ContestCounts,
  ContestRequest,
  ContestStatistics,
  PaginatedResponse,
  PatchedContestRequest,
  Payment,
  SubmissionSet,
} from '../../shared/api/types';

import { apiClient } from '../../shared/api/client';
import fetchAll from '../../shared/api/fetchAll';

// The contests that the signed-in account organizes; every contest for a
// superuser.
export function getManagedContests(): AxiosPromise<PaginatedResponse<Contest>> {
  return apiClient.get('/contests', { params: { managed: true } });
}

// A contest that the signed-in account manages; 404 for any other.
export function getManagedContest(id: string): AxiosPromise<Contest> {
  return apiClient.get(`/contests/${id}`, { params: { managed: true } });
}

// Creates a contest with its themes.
export function createContest(values: ContestRequest): AxiosPromise<Contest> {
  return apiClient.post('/contests', values);
}

// Changes the given fields of the contest; the answer is the stored contest.
// The themes, when given, are the contest's whole list: an item with an id
// changes that theme, one without adds a theme, and a stored theme that the
// list leaves out is deleted.
export function updateContest(
  id: number,
  changes: PatchedContestRequest,
): AxiosPromise<Contest> {
  return apiClient.patch(`/contests/${id}`, changes);
}

// The counts of a contest's entries, payments and ratings; 404 for a contest
// that the signed-in account does not manage.
export function getContestStatistics(
  id: number,
): AxiosPromise<ContestStatistics> {
  return apiClient.get(`/contest-statistics/${id}`);
}

// The authors, submissions and photographs of each contest that the
// signed-in account manages, by contest id.
export function getContestCounts(): AxiosPromise<
  PaginatedResponse<ContestCounts>
> {
  return apiClient.get('/contest-statistics');
}

// Which of the authors' submission sets in the contest are paid: all, some
// or none of them.
export type AuthorsPaid = ContestAuthor['paid'];

export interface AuthorFilters {
  // Words that each must be in the author's first or last name, club or
  // school; '' for every author.
  search: string;
  // Only the authors whose sets are paid so; null for every author.
  paid: AuthorsPaid | null;
}

// A page of the authors with an entry in a contest that the signed-in
// account manages, by last and then first name, of those that the filters
// let through.
export function getContestAuthors(
  id: number,
  filters: AuthorFilters,
  page: number,
  pageSize: number,
): AxiosPromise<PaginatedResponse<ContestAuthor>> {
  const search = filters.search.trim();
  return apiClient.get('/contest-authors', {
    params: {
      contest: id,
      ...(search === '' ? {} : { search }),
      ...(filters.paid === null ? {} : { paid: filters.paid }),
      page,
      page_size: pageSize,
    },
  });
}

// Every submission set of an author in a contest that the signed-in account
// manages; none for an author without one there.
export function getAuthorSubmissionSets(
  contestId: number,
  authorId: string,
): Promise<SubmissionSet[]> {
  return fetchAll(() =>
    apiClient.get<PaginatedResponse<SubmissionSet>>('/submission-sets', {
      params: { contest: contestId, author: authorId },
    }),
  );
}

// The payments of the given submission sets; a set without a payment has
// none.
export function getSubmissionSetPayments(
  submissionSetIds: readonly number[],
): Promise<Payment[]> {
  return fetchAll(() =>
    apiClient.get<PaginatedResponse<Payment>>('/payments', {
      params: { submission_set__in: submissionSetIds.join(',') },
    }),
  );
}
