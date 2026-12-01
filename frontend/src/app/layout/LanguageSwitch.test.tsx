import { act, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import i18n from '../i18n/config';
import { followLanguageChoice } from '../i18n/languageChoice';
import store from '../store';
import { deleteMessage } from '../../features/notifications/state/actions';
import { apiClient } from '../../shared/api/client';
import { networkError, page, serveApi, signIn } from '../../test/api';
import { open } from '../../test/app';
import { account, contest } from '../../test/fixtures';

beforeEach(() => {
  localStorage.clear();
  apiClient.defaults.adapter = () => new Promise(() => {});
  const notification = store.getState().notifications;
  if (notification) {
    store.dispatch(deleteMessage(notification.id));
  }
});

afterEach(async () => {
  await i18n.changeLanguage('en');
  localStorage.clear();
  // No choice is left for the next test.
  followLanguageChoice(undefined);
});

it('offers both languages, each named in itself, the current one pressed', () => {
  open('/contests');
  const group = screen.getByRole('group', { name: 'Language' });
  const slovenian = within(group).getByRole('button', { name: 'Slovenščina' });
  const english = within(group).getByRole('button', { name: 'English' });
  expect(slovenian).toHaveTextContent('SL');
  expect(slovenian).toHaveAttribute('lang', 'sl');
  expect(slovenian).toHaveAttribute('aria-pressed', 'false');
  expect(english).toHaveTextContent('EN');
  expect(english).toHaveAttribute('lang', 'en');
  expect(english).toHaveAttribute('aria-pressed', 'true');
  expect(group).toHaveTextContent('SL/EN');
});

it('switches the interface and the document language', async () => {
  const user = userEvent.setup();
  open('/contests');
  await user.click(screen.getByRole('button', { name: 'Slovenščina' }));
  expect(document.documentElement.lang).toBe('sl');
  const group = screen.getByRole('group', { name: 'Jezik' });
  expect(
    within(group).getByRole('button', { name: 'Slovenščina' }),
  ).toHaveAttribute('aria-pressed', 'true');
  expect(
    within(group).getByRole('button', { name: 'English' }),
  ).toHaveAttribute('aria-pressed', 'false');
  const nav = screen.getByRole('navigation', { name: 'Glavna navigacija' });
  for (const name of ['Aktivni natečaji', 'Urejanje prijav', 'Rezultati']) {
    expect(within(nav).getByRole('link', { name })).toBeInTheDocument();
  }

  await user.click(within(group).getByRole('button', { name: 'English' }));
  expect(document.documentElement.lang).toBe('en');
  expect(
    screen.getByRole('link', { name: 'Active contests' }),
  ).toBeInTheDocument();
});

describe('a click', () => {
  it('is stored in this browser only while signed out', async () => {
    const adapter = serveApi({ 'GET /contests': () => page([contest]) });
    const user = userEvent.setup();
    open('/contests');
    await user.click(screen.getByRole('button', { name: 'Slovenščina' }));
    expect(localStorage.getItem('rola.language')).toBe('sl');
    expect(
      adapter.mock.calls.map(([config]) => `${config.method} ${config.url}`),
    ).toEqual(['get /contests']);
  });

  it('is also saved to the account while signed in', async () => {
    signIn();
    const saved: unknown[] = [];
    let saveAnswer = (): void => {
      throw new Error('The language was not saved');
    };
    serveApi({
      'GET /contests': () => page([contest]),
      'PATCH /users/current': (config) => {
        saved.push({
          authorization: config.headers.get('Authorization'),
          body: JSON.parse(String(config.data)),
        });
        return new Promise((resolve) => {
          saveAnswer = () => resolve(account({ language: 'sl' }));
        });
      },
    });
    const user = userEvent.setup();
    open('/contests');
    await user.click(screen.getByRole('button', { name: 'Slovenščina' }));
    expect(saved).toEqual([
      { authorization: 'Bearer signed-in', body: { language: 'sl' } },
    ]);
    expect(localStorage.getItem('rola.language')).toBe('sl');
    await act(async () => saveAnswer());
    // The account that the app holds has the new language, so it stays.
    expect(screen.getByRole('button', { name: 'Slovenščina' })).toHaveAttribute(
      'aria-pressed',
      'true',
    );
    expect(i18n.resolvedLanguage).toBe('sl');
  });

  it('keeps the language on this device when the save fails', async () => {
    signIn();
    serveApi({
      'GET /contests': () => page([contest]),
      'PATCH /users/current': (config) => {
        throw networkError(config);
      },
    });
    const user = userEvent.setup();
    open('/contests');
    await user.click(screen.getByRole('button', { name: 'Slovenščina' }));
    expect(
      await screen.findByText('Prišlo je do napake v omrežju.'),
    ).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Slovenščina' })).toHaveAttribute(
      'aria-pressed',
      'true',
    );
    expect(localStorage.getItem('rola.language')).toBe('sl');
  });
});
