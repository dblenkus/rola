import { describe, expect, it } from 'vitest';
import { validateContestDraft, type ContestDraft } from './contestRules';

const now = new Date('2031-01-10T12:00:00Z');

const draft: ContestDraft = {
  title: 'Spring photographs',
  description: '',
  start_date: new Date('2031-02-01T08:00:00Z'),
  end_date: new Date('2031-02-28T22:00:00Z'),
  publish_date: new Date('2031-03-15T10:00:00Z'),
  date_of_birth_required: false,
  club_visible: false,
  club_required: false,
  school_visible: false,
  school_required: false,
};

describe('validateContestDraft', () => {
  it('accepts a contest the server accepts', () => {
    expect(validateContestDraft(draft, now)).toEqual({});
  });

  it('accepts results published at the end date', () => {
    expect(
      validateContestDraft({ ...draft, publish_date: draft.end_date }, now),
    ).toEqual({});
  });

  it('needs a title', () => {
    expect(validateContestDraft({ ...draft, title: '  ' }, now)).toEqual({
      title: 'organizer_error_title_required',
    });
  });

  it('needs every date', () => {
    expect(
      validateContestDraft(
        { ...draft, start_date: null, end_date: null, publish_date: null },
        now,
      ),
    ).toEqual({
      start_date: 'organizer_error_date_required',
      end_date: 'organizer_error_date_required',
      publish_date: 'organizer_error_date_required',
    });
  });

  it('accepts a start that has passed', () => {
    for (const start of [now, new Date('2031-01-10T00:00:00Z')]) {
      expect(
        validateContestDraft({ ...draft, start_date: start }, now),
      ).toEqual({});
    }
  });

  it('needs the end in the future', () => {
    for (const end of [now, new Date('2031-01-10T11:59:00Z')]) {
      expect(
        validateContestDraft(
          {
            ...draft,
            start_date: new Date('2031-01-01T00:00:00Z'),
            end_date: end,
          },
          now,
        ),
      ).toEqual({ end_date: 'organizer_error_end_in_future' });
    }
  });

  it('checks the order of the dates only once the end is in the future', () => {
    expect(
      validateContestDraft(
        {
          ...draft,
          start_date: new Date('2031-01-05T00:00:00Z'),
          end_date: new Date('2031-01-01T00:00:00Z'),
        },
        now,
      ),
    ).toEqual({ end_date: 'organizer_error_end_in_future' });
  });

  it('needs the end after the start', () => {
    for (const end of [draft.start_date, new Date('2031-01-31T00:00:00Z')]) {
      expect(
        validateContestDraft(
          { ...draft, end_date: end, publish_date: end },
          now,
        ),
      ).toEqual({ end_date: 'organizer_error_end_after_start' });
    }
  });

  it('needs the results no earlier than the end', () => {
    expect(
      validateContestDraft(
        { ...draft, publish_date: new Date('2031-02-28T21:59:00Z') },
        now,
      ),
    ).toEqual({ publish_date: 'organizer_error_publish_after_end' });
  });

  it('needs a required club or school to be asked for', () => {
    expect(
      validateContestDraft(
        { ...draft, club_required: true, school_required: true },
        now,
      ),
    ).toEqual({
      club_required: 'organizer_error_club_hidden',
      school_required: 'organizer_error_school_hidden',
    });
    expect(
      validateContestDraft(
        {
          ...draft,
          club_visible: true,
          club_required: true,
          school_visible: true,
          school_required: true,
        },
        now,
      ),
    ).toEqual({});
  });
});
