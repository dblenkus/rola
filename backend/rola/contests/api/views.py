"""Serve the contest and institution endpoints."""

from drf_spectacular.utils import OpenApiParameter, extend_schema, extend_schema_view
from rest_framework import mixins, viewsets
from rest_framework.permissions import IsAuthenticatedOrReadOnly

from rola.accounts.api.site import request_site
from rola.contests import services
from rola.contests.api.filters import ContestFilter
from rola.contests.api.permissions import ContestPermission
from rola.contests.api.querysets import site_contests
from rola.contests.api.serializers import ContestSerializer, InstitutionSerializer
from rola.contests.models import Contest, Institution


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

    Anyone reads contests. Organizers and superusers create contests with
    their themes, and change the ones they manage, themes included, within
    the rules of the contest's stage.

    Only the contests of the site that the request's host name belongs to
    are listed and retrieved; any other contest answers 404. A created
    contest belongs to that site.
    """

    # The schema reads the model from here; requests use get_queryset().
    queryset = Contest.objects.none()
    serializer_class = ContestSerializer
    filterset_class = ContestFilter
    # IsAuthenticatedOrReadOnly answers 401 to an anonymous write before
    # ContestPermission decides, and tells the schema that reads need no
    # login token.
    permission_classes = (IsAuthenticatedOrReadOnly, ContestPermission)
    # A change sends only the fields it changes, so there is no PUT, and
    # contests are deleted only in the Django admin.
    http_method_names = ["get", "post", "patch", "head", "options"]

    def get_queryset(self):
        """Return the contests of the request's site with their themes."""
        return site_contests(self.request).prefetch_related("themes")

    def perform_create(self, serializer):
        """Create the contest and its themes in the request's site."""
        values = self._fields(serializer)
        themes = values.pop("themes")
        serializer.instance = services.create_contest(
            self.request.user, request_site(self.request), values, themes
        )

    def perform_update(self, serializer):
        """Change the contest, and its themes if sent, under its stage's rules."""
        values = self._fields(serializer)
        themes = values.pop("themes", None)
        serializer.instance = services.update_contest(
            self.request.user, serializer.instance, values, themes
        )

    def _fields(self, serializer):
        """Return the validated contest fields, without the requesting account."""
        return {
            name: value
            for name, value in serializer.validated_data.items()
            if name != "user"
        }
