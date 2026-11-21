import { describe, expect, it } from 'vitest';
import { splitFormErrors } from './formErrors';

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
