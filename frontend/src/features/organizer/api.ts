import { AxiosPromise } from 'axios';

import {
  Contest,
  ContestRequest,
  ContestTheme,
  ContestThemeRequest,
  PaginatedResponse,
  PatchedContestRequest,
  PatchedContestThemeRequest,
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

export function createContest(values: ContestRequest): AxiosPromise<Contest> {
  return apiClient.post('/contests', values);
}

// Changes the given fields of the contest; the answer is the stored contest.
export function updateContest(
  id: number,
  changes: PatchedContestRequest,
): AxiosPromise<Contest> {
  return apiClient.patch(`/contests/${id}`, changes);
}

// Adds a theme to a contest that the signed-in account manages.
export function createTheme(
  values: ContestThemeRequest,
): AxiosPromise<ContestTheme> {
  return apiClient.post('/themes', values);
}

// Changes the given fields of the theme; the answer is the stored theme.
export function updateTheme(
  id: number,
  changes: PatchedContestThemeRequest,
): AxiosPromise<ContestTheme> {
  return apiClient.patch(`/themes/${id}`, changes);
}

export function deleteTheme(id: number): AxiosPromise<void> {
  return apiClient.delete(`/themes/${id}`);
}
