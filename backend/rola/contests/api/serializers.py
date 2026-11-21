"""Serialize contests, themes and institutions."""

from typing import Any

from drf_spectacular.extensions import OpenApiSerializerExtension
from drf_spectacular.openapi import AutoSchema
from drf_spectacular.utils import Direction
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


class ThemeSchema(OpenApiSerializerExtension):
    """Describe :class:`ThemeSerializer` in responses only.

    Contests nest their themes read-only, and drf-spectacular still builds a
    request component for every nested serializer of a request body before
    it drops the read-only field, which would leave a ``ThemeRequest`` that no
    operation uses. An empty request schema makes it discard the component.
    """

    target_class = ThemeSerializer

    def map_serializer(
        self, auto_schema: AutoSchema, direction: Direction
    ) -> dict[str, Any]:
        """Return no schema for a request, and the generated one otherwise."""
        if direction == "request":
            return {}
        return super().map_serializer(auto_schema, direction)


class ContestThemeSerializer(BaseSerializer):
    """Serialize a theme together with the contest that it belongs to."""

    class Meta(BaseSerializer.Meta):
        """Serializer configuration."""

        model = Theme
        fields = BaseSerializer.Meta.fields + [
            "contest",
            "title",
            "is_series",
            "max_photos",
        ]

    def validate_contest(self, contest: Contest) -> Contest:
        """Refuse to move a theme to another contest.

        :raises ValidationError: If a change names another contest.
        """
        if self.instance is not None and contest.pk != self.instance.contest_id:
            raise serializers.ValidationError("A theme cannot move to another contest.")
        return contest


class ContestSerializer(BaseSerializer):
    """Serializer for Contest objects."""

    # Every caller reads the same fields. A write takes the dates with their
    # offset from UTC and cleans the two texts; rola.contests.services checks
    # the rules between the fields.
    themes = ThemeSerializer(many=True, read_only=True)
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
        ]
        # The header image is uploaded in the Django admin for now.
        read_only_fields = BaseSerializer.Meta.read_only_fields + ["header_image"]
        extra_kwargs = {"description": {"max_length": 5000}}
