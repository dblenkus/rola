import { describe, expect, it } from 'vitest';
import { contestStage, keyDate } from './stage';

const start = '2031-03-01T08:00:00Z';
const end = '2031-03-31T21:59:59Z';
const publish = '2031-04-15T10:00:00Z';
const dates = { start_date: start, end_date: end, publish_date: publish };

const at = (instant: string) => new Date(instant);

describe('contestStage', () => {
  it('is upcoming until the start date', () => {
    expect(contestStage(dates, at('2031-03-01T07:59:59Z'))).toBe('upcoming');
  });

  it('is open from the start date through the end date', () => {
    expect(contestStage(dates, at(start))).toBe('open');
    expect(contestStage(dates, at('2031-03-15T12:00:00Z'))).toBe('open');
    expect(contestStage(dates, at(end))).toBe('open');
  });

  it('is in judging after the end date until the results come out', () => {
    expect(contestStage(dates, at('2031-03-31T22:00:00Z'))).toBe('judging');
    expect(contestStage(dates, at('2031-04-15T09:59:59Z'))).toBe('judging');
  });

  it('is published from the publish date', () => {
    expect(contestStage(dates, at(publish))).toBe('published');
    expect(contestStage(dates, at('2032-01-01T00:00:00Z'))).toBe('published');
  });

  it('closes entries when the results come out before the end date', () => {
    const early = { ...dates, publish_date: '2031-03-20T10:00:00Z' };
    expect(contestStage(early, at('2031-03-20T09:59:59Z'))).toBe('open');
    expect(contestStage(early, at('2031-03-20T10:00:00Z'))).toBe('published');
  });

  it('reads the dates with their offsets', () => {
    // 09:00 at +01:00 is the start's 08:00 UTC.
    const offset = { ...dates, start_date: '2031-03-01T09:00:00+01:00' };
    expect(contestStage(offset, at('2031-03-01T07:59:59Z'))).toBe('upcoming');
    expect(contestStage(offset, at('2031-03-01T08:00:00Z'))).toBe('open');
  });
});

describe('keyDate', () => {
  it('is the start date before the contest starts', () => {
    expect(keyDate(dates, 'upcoming')).toEqual(at(start));
  });

  it('is the end date while entries are open', () => {
    expect(keyDate(dates, 'open')).toEqual(at(end));
  });

  it('is the publish date while entries are open when it comes first', () => {
    const early = { ...dates, publish_date: '2031-03-20T10:00:00Z' };
    expect(keyDate(early, 'open')).toEqual(at('2031-03-20T10:00:00Z'));
  });

  it.each(['judging', 'published'] as const)(
    'is the publish date in %s',
    (stage) => {
      expect(keyDate(dates, stage)).toEqual(at(publish));
    },
  );
});
