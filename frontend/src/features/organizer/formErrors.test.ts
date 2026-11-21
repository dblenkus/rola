import { AxiosHeaders } from 'axios';
import { describe, expect, it } from 'vitest';
import { httpError } from '../../test/api';
import { contestWriteErrors, splitFormErrors } from './formErrors';

const refused = (data: unknown) =>
  httpError({ headers: new AxiosHeaders() }, 400, data);

describe('splitFormErrors', () => {
  it("keeps the form's fields and moves every other message", () => {
    expect(
      splitFormErrors(
        {
          title: ['Ensure this field has no more than 100 characters.'],
          non_field_errors: ['The contest has started.'],
          header_image: ['Upload a valid image.'],
          start_date: ['The start date must be in the future.'],
        },
        ['title', 'start_date', 'end_date'],
      ),
    ).toEqual({
      title: ['Ensure this field has no more than 100 characters.'],
      start_date: ['The start date must be in the future.'],
      non_field_errors: ['The contest has started.', 'Upload a valid image.'],
    });
  });

  it('adds no form-wide errors when every key is a field', () => {
    expect(
      splitFormErrors({ title: ['This field is required.'] }, ['title']),
    ).toEqual({ title: ['This field is required.'] });
  });
});

describe('contestWriteErrors', () => {
  it("sorts the themes' messages by item and the rest by field", () => {
    expect(
      contestWriteErrors(
        refused({
          title: ['Enter a title.'],
          themes: {
            '1': { is_series: ['Fixed.'], title: 'Too long.' },
            '3': { max_photos: ['Too many.'] },
          },
        }),
      ),
    ).toEqual({
      fields: { title: ['Enter a title.'] },
      themes: {
        items: new Map([
          [1, { is_series: ['Fixed.'], title: ['Too long.'] }],
          [3, { max_photos: ['Too many.'] }],
        ]),
        list: [],
      },
    });
  });

  it('reads the messages about the list as a whole', () => {
    expect(
      contestWriteErrors(refused({ themes: ['At least one theme.'] })),
    ).toEqual({
      fields: {},
      themes: { items: new Map(), list: ['At least one theme.'] },
    });
  });

  it('adds no failure when only items are refused', () => {
    expect(
      contestWriteErrors(refused({ themes: { '0': { title: ['Bad.'] } } }))
        .fields,
    ).toEqual({});
  });

  it('says the request failed when the answer has no messages', () => {
    expect(contestWriteErrors(refused('<html>'))).toEqual({
      fields: { non_field_errors: ['Request failed. Please try again.'] },
      themes: { items: new Map(), list: [] },
    });
  });

  it('rethrows what is not a request error', () => {
    const error = new Error('Bug');
    expect(() => contestWriteErrors(error)).toThrow(error);
  });
});
