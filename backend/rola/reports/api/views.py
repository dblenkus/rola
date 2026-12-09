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
    ContestCountsSerializer,
    ContestStatisticsSerializer,
)
from rola.reports.statistics import contest_counts, contest_statistics


class ContestStatisticsViewSet(
    mixins.ListModelMixin, mixins.RetrieveModelMixin, viewsets.GenericViewSet
):
    """Count the entries of the contests that the caller manages.

    The list counts each contest's authors, submissions and photos, and
    retrieve gives one contest's full statistics. A contest that the caller
    does not manage, or of another site than the request's, is left out of
    the list and answers 404, as an unknown one does, and a caller without a
    valid login token gets 401.
    """

    queryset = Contest.objects.none()
    permission_classes = (permissions.IsAuthenticated,)
    lookup_value_regex = ID_PATH_PATTERN

    def get_queryset(self):
        """Return the contests of the request's site that the caller manages."""
        return site_contests(self.request).managed_by(self.request.user)

    def get_serializer_class(self):
        """Serialize the list's rows of counts, or one contest's statistics."""
        if self.action == "list":
            return ContestCountsSerializer
        return ContestStatisticsSerializer

    def list(self, request, *args, **kwargs):
        """List the counts of the managed contests, in the order of their ids."""
        page = self.paginate_queryset(contest_counts(self.get_queryset()))
        return self.get_paginated_response(self.get_serializer(page, many=True).data)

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
