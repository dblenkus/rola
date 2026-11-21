"""Register the contests API endpoints on the API router."""

from rest_framework.routers import BaseRouter

from rola.contests.api.views import ContestViewSet, InstitutionViewSet, ThemeViewSet


def register(router: BaseRouter) -> None:
    """Register the contest, theme and institution endpoints."""
    router.register("contests", ContestViewSet, basename="contest")
    router.register("themes", ThemeViewSet, basename="theme")
    router.register("institutions", InstitutionViewSet, basename="institution")
