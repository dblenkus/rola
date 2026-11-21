"""Serve the contest, theme and institution endpoints."""

from drf_spectacular.utils import OpenApiParameter, extend_schema, extend_schema_view
from rest_framework import mixins, viewsets
from rest_framework.permissions import IsAuthenticatedOrReadOnly

from rola.contests import services
from rola.contests.api.filters import ContestFilter
from rola.contests.api.permissions import ContestPermission
from rola.contests.api.serializers import (
    ContestSerializer,
    ContestThemeSerializer,
    InstitutionSerializer,
)
from rola.contests.models import Contest, Institution, Theme


class InstitutionViewSet(mixins.ListModelMixin, viewsets.GenericViewSet):
    """List institutions."""

    queryset = Institution.objects.order_by("pk")
    serializer_class = InstitutionSerializer


# The filters apply to the detail too, and the schema declares the one
# that the organizer pages send there.
@extend_schema_view(
    retrieve=extend_schema(
        parameters=[
            OpenApiParameter(
                "managed",
                bool,
                description="When true, answer 404 unless the caller organizes "
                "the contest or is a superuser.",
            )
        ]
    )
)
class ContestViewSet(
    mixins.CreateModelMixin, mixins.UpdateModelMixin, viewsets.ReadOnlyModelViewSet
):
    """List and retrieve contests with their themes, and create and change them.

    Anyone reads contests. Organizers and superusers create contests, and
    change the ones they manage within the rules of the contest's stage.
    """

    queryset = Contest.objects.prefetch_related("themes")
    serializer_class = ContestSerializer
    filterset_class = ContestFilter
    # IsAuthenticatedOrReadOnly answers 401 to an anonymous write before
    # ContestPermission decides, and tells the schema that reads need no
    # login token.
    permission_classes = (IsAuthenticatedOrReadOnly, ContestPermission)
    # A change sends only the fields it changes, so there is no PUT, and
    # contests are deleted only in the Django admin.
    http_method_names = ["get", "post", "patch", "head", "options"]

    def perform_create(self, serializer):
        """Create the contest under the creation rules."""
        serializer.instance = services.create_contest(
            self.request.user, self._fields(serializer)
        )

    def perform_update(self, serializer):
        """Change the contest under the rules of its stage."""
        serializer.instance = services.update_contest(
            self.request.user, serializer.instance, self._fields(serializer)
        )

    def _fields(self, serializer):
        """Return the validated contest fields, without the requesting account."""
        return {
            name: value
            for name, value in serializer.validated_data.items()
            if name != "user"
        }


class ThemeViewSet(
    mixins.CreateModelMixin,
    mixins.RetrieveModelMixin,
    mixins.UpdateModelMixin,
    mixins.DestroyModelMixin,
    viewsets.GenericViewSet,
):
    """Retrieve a theme, and add, change and delete the themes of a contest.

    Anyone reads a theme. There is no theme list: a contest lists its
    themes. The accounts that manage a contest add, change and delete its
    themes within the rules of the contest's stage.
    """

    queryset = Theme.objects.select_related("contest")
    serializer_class = ContestThemeSerializer
    permission_classes = (IsAuthenticatedOrReadOnly, ContestPermission)
    # A change sends only the fields it changes, so there is no PUT.
    http_method_names = ["get", "post", "patch", "delete", "head", "options"]

    def perform_create(self, serializer):
        """Add the theme to a contest that the account manages."""
        contest = serializer.validated_data["contest"]
        self.check_object_permissions(self.request, contest)
        serializer.instance = services.create_theme(
            self.request.user, contest, self._fields(serializer)
        )

    def perform_update(self, serializer):
        """Change the theme under the rules of its contest's stage."""
        serializer.instance = services.update_theme(
            self.request.user, serializer.instance, self._fields(serializer)
        )

    def perform_destroy(self, instance):
        """Delete the theme under the rules of its contest's stage."""
        services.delete_theme(self.request.user, instance)

    def _fields(self, serializer):
        """Return the validated theme fields, without the account and contest."""
        return {
            name: value
            for name, value in serializer.validated_data.items()
            if name not in ("user", "contest")
        }
