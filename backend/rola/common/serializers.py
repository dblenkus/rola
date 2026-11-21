"""Serializers and serializer fields shared by the apps."""

from datetime import datetime
from typing import Any

from django.utils import timezone
from rest_framework import serializers
from rest_framework.fields import empty

from rola.common.html import sanitize_html


class BaseSerializer(serializers.ModelSerializer[Any]):
    """Base serializer for Rola models."""

    user = serializers.HiddenField(
        default=serializers.CreateOnlyDefault(serializers.CurrentUserDefault())
    )

    class Meta:
        """Serializer configuration."""

        fields = ["id", "user", "created", "modified"]
        read_only_fields = ["id"]


class AwareDateTimeField(serializers.DateTimeField):
    """Accept only a date and time that names its offset from UTC.

    A plain date-time field reads a value without an offset in the server's
    time zone, which is not the one the client meant, so this one refuses
    it instead.
    """

    default_error_messages = {
        "naive": "Include the offset from UTC, such as Z or +01:00.",
    }

    def enforce_timezone(self, value: datetime) -> datetime:
        """Refuse a value without an offset, and convert the others.

        :raises ValidationError: If the value has no offset from UTC.
        """
        if timezone.is_naive(value):
            self.fail("naive")
        return super().enforce_timezone(value)


class SanitizedHtmlField(serializers.CharField):
    """Accept HTML and keep only what :func:`~rola.common.html.sanitize_html` allows.

    The length limit applies to the HTML as sent, before it is cleaned:
    cleaning adds ``rel`` to links and escapes stray characters, so the
    stored text may be a little longer.
    """

    def run_validation(self, data: Any = empty) -> str:
        """Validate the text as a plain string, then clean it.

        :param data: The value that the request sent.
        :return: The cleaned HTML.
        """
        value: str = super().run_validation(data)
        return sanitize_html(value)
