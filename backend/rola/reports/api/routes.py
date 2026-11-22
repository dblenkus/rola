"""Register the reports API endpoints on the API router."""

from rest_framework.routers import BaseRouter

from rola.reports.api.views import ContestAuthorViewSet, ContestStatisticsViewSet


def register(router: BaseRouter) -> None:
    """Register the contest statistics and contest author endpoints."""
    router.register(
        "contest-statistics", ContestStatisticsViewSet, basename="contest-statistics"
    )
    router.register("contest-authors", ContestAuthorViewSet, basename="contest-author")
