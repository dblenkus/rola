"""Filter the contest author list."""

from django.shortcuts import get_object_or_404
from django_filters import rest_framework as filters

from rola.common.filters import IdFilter
from rola.contests.models import Contest
from rola.reports.statistics import contest_authors


class ContestAuthorFilter(filters.FilterSet):
    """Select the authors of one contest that the caller manages."""

    contest = IdFilter(
        method="filter_contest",
        required=True,
        help_text="The contest whose authors to list. Answers 404 unless the "
        "caller organizes the contest or is a superuser.",
    )

    def filter_contest(self, queryset, name, value: int):
        """Return the contest's authors with their counts.

        :raises Http404: If the caller does not manage the contest, or there
            is no such contest.
        """
        contest = get_object_or_404(
            Contest.objects.managed_by(self.request.user), pk=value
        )
        return contest_authors(queryset, contest)
