"""Serialize contests, themes and institutions."""

from typing import Any

from drf_spectacular.extensions import OpenApiSerializerFieldExtension
from drf_spectacular.openapi import AutoSchema
from drf_spectacular.plumbing import build_array_type
from drf_spectacular.utils import Direction, extend_schema_serializer
from rest_framework import serializers

from rola.common.serializers import (
    AwareDateTimeField,
    BaseSerializer,
    SanitizedHtmlField,
)
from rola.contests.models import Contest, Institution, Theme


class InstitutionSerializer(BaseSerializer):
    """Serializer for Institution objects."""

    class Meta(BaseSerializer.Meta):
        """Serializer configuration."""

        model = Institution
        fields = BaseSerializer.Meta.fields + ["name", "kind"]


class ThemeSerializer(BaseSerializer):
    """Serializer for Theme objects."""

    class Meta(BaseSerializer.Meta):
        """Serializer configuration."""

        model = Theme
        fields = BaseSerializer.Meta.fields + [
            "title",
            "is_series",
            "max_photos",
        ]


#: The most themes that one write of a contest may list.
MAX_THEMES = 50


class ThemeListSerializer(serializers.ListSerializer[Theme]):
    """Read and write a contest's whole list of themes.

    Each item reads as :class:`ThemeSerializer`. On a write, an item with an
    id names a stored theme of the contest, and an item without one is a
    new theme; :mod:`rola.contests.services` decides what the list changes.
    """


# A request names the component of the item ThemeRequest, after the Theme
# that a response holds.
@extend_schema_serializer(component_name="Theme")
class ThemeItemSerializer(serializers.ModelSerializer[Theme]):
    """Write a theme as an item of its contest's list of themes."""

    id = serializers.IntegerField(required=False)

    class Meta:
        """Serializer configuration."""

        model = Theme
        fields = ["id", "title", "is_series", "max_photos"]
        list_serializer_class = ThemeListSerializer

    def validate(self, attrs: dict[str, Any]) -> dict[str, Any]:
        """Require the title and the number of photographs of every item.

        A partial change of the contest skips the required fields of its
        nested items too, but its list of themes is whole, so each item
        states them.

        :raises ValidationError: If the item leaves out one of them.
        """
        missing = [name for name in ("title", "max_photos") if name not in attrs]
        if missing:
            raise serializers.ValidationError(
                {name: ["This field is required."] for name in missing}
            )
        return attrs

    def to_representation(self, instance: Theme) -> dict[str, Any]:
        """Return the theme as :class:`ThemeSerializer` reads it."""
        return ThemeSerializer(context=self.context).to_representation(instance)


class ContestThemesSchema(OpenApiSerializerFieldExtension):
    """Describe a contest's themes by direction.

    A response lists each theme as :class:`ThemeSerializer` reads it, and a
    request as :class:`ThemeItemSerializer` writes it, with at least one
    item and at most :data:`MAX_THEMES`.
    """

    target_class = ThemeListSerializer

    def map_serializer_field(
        self, auto_schema: AutoSchema, direction: Direction
    ) -> dict[str, Any]:
        """Return the array of theme components for the direction."""
        if direction == "request":
            item = auto_schema.resolve_serializer(self.target.child, direction)
            return {
                **build_array_type(item.ref),
                "minItems": 1,
                "maxItems": MAX_THEMES,
            }
        theme = auto_schema.resolve_serializer(ThemeSerializer, direction)
        return build_array_type(theme.ref)


class ContestSerializer(BaseSerializer):
    """Serializer for Contest objects."""

    # Every caller reads the same fields. A write takes the dates with their
    # offset from UTC and cleans the two texts; rola.contests.services checks
    # the rules between the fields, and of the themes. Judging contests nest
    # their own theme serializer.
    themes: serializers.BaseSerializer[Any] = ThemeListSerializer(
        child=ThemeItemSerializer(), max_length=MAX_THEMES
    )
    start_date = AwareDateTimeField()
    end_date = AwareDateTimeField()
    publish_date = AwareDateTimeField()
    notice_html = SanitizedHtmlField(
        max_length=50_000, required=False, allow_blank=True
    )
    confirmation_html = SanitizedHtmlField(
        max_length=50_000, required=False, allow_blank=True
    )

    class Meta(BaseSerializer.Meta):
        """Serializer configuration."""

        model = Contest
        fields = BaseSerializer.Meta.fields + [
            "title",
            "description",
            "start_date",
            "end_date",
            "publish_date",
            "themes",
            "header_image",
            "notice_html",
            "confirmation_html",
            "date_of_birth_required",
            "club_visible",
            "club_required",
            "school_visible",
            "school_required",
            "max_file_size",
            "min_long_edge",
            "max_long_edge",
            "min_short_edge",
        ]
        # The header image is uploaded in the Django admin for now.
        read_only_fields = BaseSerializer.Meta.read_only_fields + ["header_image"]
        extra_kwargs = {"description": {"max_length": 5000}}
