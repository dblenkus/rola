import { describe, expect, it } from 'vitest';
import type { Contest } from '../../shared/api/types';
import { contest } from '../../test/fixtures';
import {
  changedContestFields,
  contestDraft,
  editableContestFields,
  keepLaterChanges,
  photoLimitFigures,
  validateContestChanges,
  validateContestDraft,
  type ContestDraft,
} from './contestRules';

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
  max_file_size: null,
  min_long_edge: null,
  max_long_edge: null,
  min_short_edge: null,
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

describe('editableContestFields', () => {
  const texts = ['title', 'description'];
  const entrants = [
    'date_of_birth_required',
    'club_visible',
    'club_required',
    'school_visible',
    'school_required',
  ];
  const photoLimits = [
    'max_file_size',
    'min_long_edge',
    'max_long_edge',
    'min_short_edge',
  ];

  it.each([
    [
      'upcoming',
      [
        ...texts,
        'start_date',
        'end_date',
        'publish_date',
        ...entrants,
        ...photoLimits,
      ],
    ],
    ['open', [...texts, 'end_date', 'publish_date']],
    ['judging', [...texts, 'publish_date']],
    ['published', texts],
  ] as const)(
    'leaves open in the %s stage what the server does',
    (stage, fields) => {
      expect([...editableContestFields(stage)].sort()).toEqual(
        [...fields].sort(),
      );
    },
  );
});

describe('contestDraft', () => {
  it('holds the stored values with the dates as moments', () => {
    const stored: Contest = {
      ...contest,
      description: null,
      start_date: '2031-02-01T08:00:00Z',
      end_date: '2031-02-28T22:00:00+01:00',
      publish_date: '2031-03-15T10:00:00Z',
      club_visible: true,
      club_required: true,
      max_file_size: 2_621_440,
      min_short_edge: 1200,
    };
    expect(contestDraft(stored)).toEqual({
      title: contest.title,
      description: '',
      start_date: new Date('2031-02-01T08:00:00Z'),
      end_date: new Date('2031-02-28T21:00:00Z'),
      publish_date: new Date('2031-03-15T10:00:00Z'),
      date_of_birth_required: false,
      club_visible: true,
      club_required: true,
      school_visible: false,
      school_required: false,
      max_file_size: 2_621_440,
      min_long_edge: 2500,
      max_long_edge: null,
      min_short_edge: 1200,
    });
  });

  it('refuses a contest without its photograph limits', () => {
    const partial: Contest = { ...contest };
    delete partial.max_long_edge;
    expect(() => contestDraft(partial)).toThrow(/max_long_edge/);
  });

  it('refuses a contest without its entrant details', () => {
    const partial: Contest = { ...contest };
    delete partial.school_visible;
    expect(() => contestDraft(partial)).toThrow(/school_visible/);
  });
});

describe('changedContestFields', () => {
  it('names the fields whose values differ', () => {
    expect(changedContestFields(draft, { ...draft })).toEqual([]);
    expect(
      changedContestFields(draft, {
        ...draft,
        title: 'Summer photographs',
        // The same moment as another Date.
        start_date: new Date('2031-02-01T08:00:00Z'),
        publish_date: new Date('2031-03-15T10:01:00Z'),
        school_visible: true,
        min_short_edge: 1200,
      }),
    ).toEqual(['title', 'publish_date', 'school_visible', 'min_short_edge']);
  });
});

describe('keepLaterChanges', () => {
  it('takes the stored values but keeps what changed after the save', () => {
    const sent = { ...draft, title: ' Summer ', description: 'Light.' };
    const stored = { ...sent, title: 'Summer', description: '<p>Light.</p>' };
    const current = {
      ...sent,
      description: 'Light and shade.',
      // The same moment as another Date: not a later change.
      start_date: new Date('2031-02-01T08:00:00Z'),
      school_visible: true,
    };
    expect(keepLaterChanges(stored, sent, current)).toEqual({
      ...stored,
      description: 'Light and shade.',
      school_visible: true,
    });
  });
});

describe('validateContestChanges', () => {
  // The draft's contest while entries are open.
  const openNow = new Date('2031-02-10T12:00:00Z');

  it('accepts no change and a change the server accepts', () => {
    expect(validateContestChanges(draft, draft, openNow)).toEqual({});
    expect(
      validateContestChanges(
        draft,
        { ...draft, end_date: new Date('2031-03-01T22:00:00Z') },
        openNow,
      ),
    ).toEqual({});
  });

  it('leaves an unchanged date that has passed alone', () => {
    const late = new Date('2031-03-20T00:00:00Z');
    expect(
      validateContestChanges(draft, { ...draft, title: 'Renamed' }, late),
    ).toEqual({});
  });

  it('needs a title', () => {
    expect(
      validateContestChanges(draft, { ...draft, title: ' ' }, openNow),
    ).toEqual({ title: 'organizer_error_title_required' });
  });

  it('needs a changed date in the future', () => {
    for (const end of [openNow, new Date('2031-02-10T11:59:00Z')]) {
      expect(
        validateContestChanges(draft, { ...draft, end_date: end }, openNow),
      ).toEqual({ end_date: 'organizer_error_date_in_future' });
    }
    expect(
      validateContestChanges(draft, { ...draft, publish_date: null }, openNow),
    ).toEqual({ publish_date: 'organizer_error_date_required' });
  });

  it('accepts a changed start that has passed', () => {
    const upcomingNow = new Date('2031-01-10T12:00:00Z');
    expect(
      validateContestChanges(
        draft,
        { ...draft, start_date: new Date('2031-01-10T00:00:00Z') },
        upcomingNow,
      ),
    ).toEqual({});
  });

  it('checks the order only once the changed dates pass', () => {
    expect(
      validateContestChanges(
        draft,
        {
          ...draft,
          end_date: new Date('2031-02-01T00:00:00Z'),
          publish_date: new Date('2031-01-31T00:00:00Z'),
        },
        openNow,
      ),
    ).toEqual({
      end_date: 'organizer_error_date_in_future',
      publish_date: 'organizer_error_date_in_future',
    });
  });

  it('marks the date of a pair that changed', () => {
    const upcomingNow = new Date('2031-01-10T12:00:00Z');
    expect(
      validateContestChanges(
        draft,
        { ...draft, start_date: new Date('2031-03-01T00:00:00Z') },
        upcomingNow,
      ),
    ).toEqual({ start_date: 'organizer_error_start_before_end' });
    expect(
      validateContestChanges(
        draft,
        { ...draft, end_date: new Date('2031-01-20T00:00:00Z') },
        upcomingNow,
      ),
    ).toEqual({ end_date: 'organizer_error_end_after_start' });
    expect(
      validateContestChanges(
        draft,
        { ...draft, end_date: new Date('2031-03-20T00:00:00Z') },
        openNow,
      ),
    ).toEqual({ end_date: 'organizer_error_end_before_publish' });
    expect(
      validateContestChanges(
        draft,
        { ...draft, publish_date: new Date('2031-02-20T00:00:00Z') },
        openNow,
      ),
    ).toEqual({ publish_date: 'organizer_error_publish_after_end' });
  });

  it('marks the later date when both dates of a pair change', () => {
    expect(
      validateContestChanges(
        draft,
        {
          ...draft,
          end_date: new Date('2031-04-01T00:00:00Z'),
          publish_date: new Date('2031-03-31T00:00:00Z'),
        },
        openNow,
      ),
    ).toEqual({ publish_date: 'organizer_error_publish_after_end' });
  });

  it('leaves dates out of order alone when no change touches them', () => {
    // An older contest whose results came before its end date.
    const legacy = { ...draft, publish_date: new Date('2031-02-20T00:00:00Z') };
    // The start date's pair is the start and the end, which are in order.
    expect(
      validateContestChanges(
        legacy,
        { ...legacy, start_date: new Date('2031-01-20T00:00:00Z') },
        new Date('2031-01-10T12:00:00Z'),
      ),
    ).toEqual({});
    expect(
      validateContestChanges(legacy, { ...legacy, title: 'Renamed' }, openNow),
    ).toEqual({});
  });

  it('needs a required club or school to be asked for', () => {
    expect(
      validateContestChanges(
        draft,
        { ...draft, club_required: true, school_required: true },
        openNow,
      ),
    ).toEqual({
      club_required: 'organizer_error_club_hidden',
      school_required: 'organizer_error_school_hidden',
    });
  });
});

describe('photograph limits', () => {
  const limits = (changes: Partial<ContestDraft>) => ({ ...draft, ...changes });

  it('accepts unset limits and limits within the hard limits', () => {
    expect(validateContestDraft(draft, now)).toEqual({});
    expect(
      validateContestDraft(
        limits({
          max_file_size: 10_485_760,
          min_long_edge: 6000,
          max_long_edge: 6000,
          min_short_edge: 6000,
        }),
        now,
      ),
    ).toEqual({});
  });

  it('refuses a maximum beyond the hard limit', () => {
    expect(
      validateContestDraft(
        limits({ max_file_size: 10_485_761, max_long_edge: 6001 }),
        now,
      ),
    ).toEqual({
      max_file_size: 'organizer_error_max_file_size',
      max_long_edge: 'organizer_error_max_long_edge',
    });
  });

  it("accepts a minimum equal to the contest's maximum long edge", () => {
    expect(
      validateContestDraft(
        limits({
          min_long_edge: 2000,
          max_long_edge: 2000,
          min_short_edge: 2000,
        }),
        now,
      ),
    ).toEqual({});
  });

  it("refuses a minimum above the contest's maximum long edge", () => {
    expect(
      validateContestDraft(
        limits({
          min_long_edge: 2001,
          max_long_edge: 2000,
          min_short_edge: 2001,
        }),
        now,
      ),
    ).toEqual({
      min_long_edge: 'organizer_error_min_long_edge',
      min_short_edge: 'organizer_error_min_short_edge',
    });
  });

  it('refuses a minimum above the hard limit while no maximum is set', () => {
    expect(
      validateContestDraft(
        limits({ min_long_edge: 6001, min_short_edge: 6001 }),
        now,
      ),
    ).toEqual({
      min_long_edge: 'organizer_error_min_long_edge',
      min_short_edge: 'organizer_error_min_short_edge',
    });
  });

  it('checks the limits of a change only when one of them changed', () => {
    const openNow = new Date('2031-02-10T12:00:00Z');
    // A hard limit lowered below the contest's own.
    const stored = limits({ max_long_edge: 7000 });
    expect(
      validateContestChanges(stored, { ...stored, title: 'Renamed' }, openNow),
    ).toEqual({});
    expect(
      validateContestChanges(
        stored,
        { ...stored, min_short_edge: 1000 },
        openNow,
      ),
    ).toEqual({ max_long_edge: 'organizer_error_max_long_edge' });
  });

  it('names the hard limits and the longest long edge the draft allows', () => {
    expect(photoLimitFigures(draft)).toEqual({
      size: 10,
      maxEdge: 6000,
      longestEdge: 6000,
    });
    expect(photoLimitFigures(limits({ max_long_edge: 2800 }))).toEqual({
      size: 10,
      maxEdge: 6000,
      longestEdge: 2800,
    });
  });
});
