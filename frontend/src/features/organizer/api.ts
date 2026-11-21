import { AxiosPromise } from 'axios';

import {
  Contest,
  ContestRequest,
  PaginatedResponse,
  PatchedContestRequest,
} from '../../shared/api/types';

import { apiClient } from '../../shared/api/client';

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
