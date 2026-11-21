import { AxiosPromise } from 'axios';

import {
  Contest,
  ContestRequest,
  PaginatedResponse,
} from '../../shared/api/types';

import { apiClient } from '../../shared/api/client';

// The contests that the signed-in account organizes; every contest for a
// superuser.
export function getManagedContests(): AxiosPromise<PaginatedResponse<Contest>> {
  return apiClient.get('/contests', { params: { managed: true } });
}

export function createContest(values: ContestRequest): AxiosPromise<Contest> {
  return apiClient.post('/contests', values);
}
