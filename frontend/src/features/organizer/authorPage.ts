// The way from a contest's overview to an author's page and back. The link
// to the author carries the overview's search, its filters, in the
// location's state, so that the way back restores them. A page opened
// without that state, from a bookmark or a new tab, goes back to the
// overview without filters.

interface AuthorPageState {
  overviewSearch: string;
}

export function authorPath(contestId: number, authorId: number): string {
  return `/organizer/contests/${contestId}/authors/${authorId}`;
}

// The state for a link from the overview at `search` to an author's page.
export function authorLinkState(search: string): AuthorPageState {
  return { overviewSearch: search };
}

// The overview to go back to from an author's page with the given location
// state.
export function overviewPath(contestId: number, state: unknown): string {
  const overview = `/organizer/contests/${contestId}`;
  if (
    typeof state === 'object' &&
    state !== null &&
    'overviewSearch' in state &&
    typeof state.overviewSearch === 'string' &&
    state.overviewSearch.startsWith('?')
  ) {
    return `${overview}${state.overviewSearch}`;
  }
  return overview;
}
