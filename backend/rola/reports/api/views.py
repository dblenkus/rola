"""Serve a contest's statistics and authors to the contest's managers."""

from drf_spectacular.utils import OpenApiParameter, extend_schema
from rest_framework import mixins, permissions, viewsets
from rest_framework.response import Response

from rola.common.ids import ID_PATH_PATTERN
from rola.contests.api.querysets import site_contests
from rola.contests.models import Contest
from rola.entries.models import Author, Submission
from rola.reports.api.filters import ContestAuthorFilter
from rola.reports.api.serializers import (
    ContestAuthorSerializer,
    ContestStatisticsSerializer,
)
from rola.reports.statistics import contest_statistics


class ContestStatisticsViewSet(mixins.RetrieveModelMixin, viewsets.GenericViewSet):
    """Retrieve the statistics of a contest that the caller manages.

    A contest that the caller does not manage, or of another site than the
    request's, answers 404, as an unknown one does, and a caller without a
    valid login token gets 401.
    """

    queryset = Contest.objects.none()
    serializer_class = ContestStatisticsSerializer
    permission_classes = (permissions.IsAuthenticated,)
    lookup_value_regex = ID_PATH_PATTERN

    def get_queryset(self):
        """Return the contests of the request's site that the caller manages."""
        return site_contests(self.request).managed_by(self.request.user)

    @extend_schema(
        parameters=[
            OpenApiParameter(
                "id",
                int,
                OpenApiParameter.PATH,
                description="The id of the contest.",
            )
        ]
    )
    def retrieve(self, request, *args, **kwargs):
        """Count the contest's entries, payments and ratings."""
        contest = self.get_object()
        return Response(self.get_serializer(contest_statistics(contest)).data)


class ContestAuthorViewSet(mixins.ListModelMixin, viewsets.GenericViewSet):
    """List the authors of a contest that the caller manages, with their entries.

    The ``contest`` filter is required. A contest that the caller does not
    manage, or of another site than the request's, answers 404, as an
    unknown one does, and a caller without a valid login token gets 401.
    """

    queryset = Author.objects.none()
    serializer_class = ContestAuthorSerializer
    permission_classes = (permissions.IsAuthenticated,)
    filterset_class = ContestAuthorFilter

    def get_queryset(self):
        """Return the authors with a submission in a contest of the site the caller manages.

        The ``contest`` filter narrows them to one contest; this restriction
        keeps other contests' authors out even without it.
        """
        managed = site_contests(self.request).managed_by(self.request.user)
        entered = Submission.objects.filter(theme__contest__in=managed)
        return Author.objects.filter(pk__in=entered.values("author"))
