import { act, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { expect, it, onTestFinished, vi } from 'vitest';
import i18n from '../../../app/i18n/config';
import { serveApi, withStatus } from '../../../test/api';
import PasswordResetRequest from './PasswordResetRequest';

it('asks for the email on a titled page', () => {
  render(
    <MemoryRouter>
      <PasswordResetRequest />
    </MemoryRouter>,
  );
  expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
  expect(document.title).toBe('Password reset · Rola');
  const email = screen.getByRole('textbox', { name: 'Email' });
  expect(email).toHaveAttribute('type', 'email');
  expect(email).toHaveAttribute('autocomplete', 'email');
  expect(email).toHaveAttribute('inputmode', 'email');
  expect(email).toBeRequired();
  expect(email).toHaveFocus();
  expect(
    screen.getByRole('button', { name: 'Request Password Reset' }),
  ).toHaveAttribute('type', 'submit');
});

it('asks for the email in the language the page shows', async () => {
  onTestFinished(async () => {
    await i18n.changeLanguage('en');
  });
  const sent: unknown[] = [];
  serveApi({
    'POST /password-reset-requests': (config) => {
      sent.push(JSON.parse(String(config.data)));
      return withStatus(202, '');
    },
  });
  const user = userEvent.setup();
  render(
    <MemoryRouter>
      <PasswordResetRequest />
    </MemoryRouter>,
  );
  await user.type(
    screen.getByRole('textbox', { name: 'Email' }),
    'ana@example.com',
  );
  const submit = screen.getByRole('button', { name: 'Request Password Reset' });
  await act(async () => {
    await i18n.changeLanguage('sl');
  });
  await user.click(submit);
  await vi.waitFor(() =>
    expect(sent).toEqual([{ email: 'ana@example.com', language: 'sl' }]),
  );
});
