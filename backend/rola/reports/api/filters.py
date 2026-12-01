"""Filter the contest author list."""

from django.db.models import Q
from django.shortcuts import get_object_or_404
from django_filters import rest_framework as filters

from rola.common.filters import IdFilter
from rola.contests.api.querysets import site_contests
from rola.reports.statistics import PAID_STATES, contest_authors


class ContestAuthorFilter(filters.FilterSet):
    """Select the authors of one contest that the caller manages.

    The filters apply in the order they are declared, so ``search`` and
    ``paid`` narrow the authors that ``contest`` selects and annotates.
    """

    contest = IdFilter(
        method="filter_contest",
        required=True,
        help_text="The contest whose authors to list. Answers 404 unless the "
        "contest is of the request's site and the caller organizes it or is a "
        "superuser.",
    )
    search = filters.CharFilter(
        method="filter_search",
        help_text="Words separated by spaces, each of which the author's first "
        "name, last name, club or school must contain, ignoring case.",
    )
    paid = filters.ChoiceFilter(
        choices=[(state, state) for state in PAID_STATES],
        help_text="Only the authors with all, some or none of their submission "
        "sets in the contest paid.",
    )

    def filter_contest(self, queryset, name, value: int):
        """Return the contest's authors with their counts.

        :raises Http404: If the caller does not manage the contest, it is of
            another site than the request's, or there is no such contest.
        """
        contest = get_object_or_404(
            site_contests(self.request).managed_by(self.request.user), pk=value
        )
        return contest_authors(queryset, contest)

    def filter_search(self, queryset, name, value: str):
        """Keep the authors whose names, club or school contain every word."""
        for term in value.split():
            queryset = queryset.filter(
                Q(first_name__icontains=term)
                | Q(last_name__icontains=term)
                | Q(club__icontains=term)
                | Q(school__icontains=term)
            )
        return queryset
