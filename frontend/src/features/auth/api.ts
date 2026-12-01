import type { components } from '../../shared/api/generated-api';
import { AxiosPromise } from 'axios';

import { shownLanguage } from '../../app/i18n/languageChoice';
import { apiClient } from '../../shared/api/client';
import type { AuthToken } from '../../shared/api/token';
import type { CurrentUser } from '../../shared/api/types';

type Schemas = components['schemas'];
export type LoginPayload = Schemas['LoginRequest'];
// The new account's language is the one the page shows.
export type RegisterPayload = Omit<Schemas['UserRequest'], 'language'>;
export type CurrentUserPatch = Schemas['PatchedCurrentUserRequest'];
export type ActivateUserPayload = Schemas['ActivationRequest'];
// The reset email is written in the language the page shows.
export type RequestPasswordResetPayload = Omit<
  Schemas['RequestPasswordResetRequest'],
  'language'
>;
export type PasswordResetPayload = Schemas['PasswordResetRequest'];

export function loginUser(payload: LoginPayload): AxiosPromise<AuthToken> {
  return apiClient.post('/tokens', payload);
}

// Names the session to expire, because logging out removes it from storage
// before the request is sent.
export function logoutUser(authorization: string): AxiosPromise<void> {
  return apiClient.delete('/tokens/current', {
    headers: { Authorization: authorization },
  });
}

// Names the session it asks about, so that the answer cannot belong to an
// account that signed in since, in this tab or another.
export function getCurrentAccount(
  authorization: string,
): AxiosPromise<CurrentUser> {
  return apiClient.get('/users/current', {
    headers: { Authorization: authorization },
  });
}

// Names the session it changes, as getCurrentAccount does.
export function updateCurrentUser(
  authorization: string,
  patch: CurrentUserPatch,
): AxiosPromise<CurrentUser> {
  return apiClient.patch('/users/current', patch, {
    headers: { Authorization: authorization },
  });
}

export function registerUser(payload: RegisterPayload): AxiosPromise<void> {
  return apiClient.post('/users', { ...payload, language: shownLanguage() });
}

export function activateUser(payload: ActivateUserPayload): AxiosPromise<void> {
  return apiClient.post('/activations', payload);
}

export function requestPasswordReset(
  payload: RequestPasswordResetPayload,
): AxiosPromise<void> {
  return apiClient.post('/password-reset-requests', {
    ...payload,
    language: shownLanguage(),
  });
}

export function resetPassword(
  payload: PasswordResetPayload,
): AxiosPromise<void> {
  return apiClient.post('/password-resets', payload);
}
