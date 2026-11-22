"""Serialize a contest's statistics and authors for its managers."""

from itertools import groupby
from typing import Any

from drf_spectacular.utils import extend_schema_field
from rest_framework import serializers

from rola.entries.models import Author


class StatisticsTotalsSerializer(serializers.Serializer):
    """Serialize the counts of a whole contest."""

    photos = serializers.IntegerField()
    submissions = serializers.IntegerField()
    authors = serializers.IntegerField()
    accounts = serializers.IntegerField(
        help_text="The entrant accounts that uploaded a submission set."
    )
    submission_sets = serializers.IntegerField()
    paid_submission_sets = serializers.IntegerField()
    paid_submissions = serializers.IntegerField(
        help_text="The submissions in at least one paid submission set."
    )
    paid_photos = serializers.IntegerField()


class ThemeStatisticsSerializer(serializers.Serializer):
    """Serialize the counts of one theme."""

    id = serializers.IntegerField()
    title = serializers.CharField()
    photos = serializers.IntegerField()
    submissions = serializers.IntegerField()
    authors = serializers.IntegerField()
    paid_submissions = serializers.IntegerField()
    paid_photos = serializers.IntegerField()


class JuryStatisticsSerializer(serializers.Serializer):
    """Serialize the progress of a contest's jury."""

    judges = serializers.IntegerField()
    ratings = serializers.IntegerField(
        help_text="The ratings that the judges gave to paid submissions."
    )
    expected_ratings = serializers.IntegerField(
        help_text="One rating from each judge for each paid submission."
    )


class DailySubmissionsSerializer(serializers.Serializer):
    """Serialize the submissions entered on one day."""

    date = serializers.DateField(help_text="A day in the server's time zone.")
    submissions = serializers.IntegerField()


class ContestStatisticsSerializer(serializers.Serializer):
    """Serialize a contest's statistics.

    The instance is what :func:`~rola.reports.statistics.contest_statistics`
    returns.
    """

    totals = StatisticsTotalsSerializer()
    themes = ThemeStatisticsSerializer(
        many=True, help_text="Every theme of the contest, in the theme order."
    )
    jury = JuryStatisticsSerializer()
    daily = DailySubmissionsSerializer(
        many=True,
        help_text="The days with submissions, in order; days without any are left out.",
    )


class AuthorThemeEntriesSerializer(serializers.Serializer):
    """Serialize an author's entries in one theme."""

    theme = serializers.IntegerField()
    photos = serializers.IntegerField()
    submissions = serializers.IntegerField()


class ContestAuthorSerializer(serializers.ModelSerializer):
    """Serialize an author's entries in a contest, without private details.

    The instance is an author that
    :func:`~rola.reports.statistics.contest_authors` selects.
    """

    PAID_CHOICES = ["all", "some", "none"]

    themes = serializers.SerializerMethodField()
    photos = serializers.SerializerMethodField()
    submissions = serializers.SerializerMethodField()
    paid = serializers.SerializerMethodField()

    class Meta:
        """Serializer configuration.

        The fields are listed one by one, so that the author's email, date
        of birth, mentor and distinction never reach organizers.
        """

        model = Author
        fields = [
            "id",
            "first_name",
            "last_name",
            "club",
            "school",
            "themes",
            "photos",
            "submissions",
            "paid",
        ]

    @extend_schema_field(AuthorThemeEntriesSerializer(many=True))
    def get_themes(self, author) -> list[dict[str, Any]]:
        """List the author's entries per theme, in the theme order."""
        entries = []
        for theme, group in groupby(
            author.contest_submissions, key=lambda item: item.theme_id
        ):
            submissions = list(group)
            entries.append(
                {
                    "theme": theme,
                    "photos": sum(item.photo_count for item in submissions),
                    "submissions": len(submissions),
                }
            )
        return entries

    def get_photos(self, author) -> int:
        """Count the author's photos in the contest."""
        return sum(item.photo_count for item in author.contest_submissions)

    def get_submissions(self, author) -> int:
        """Count the author's submissions in the contest."""
        return len(author.contest_submissions)

    @extend_schema_field(serializers.ChoiceField(choices=PAID_CHOICES))
    def get_paid(self, author) -> str:
        """Tell whether all, some or none of the author's submission sets are paid."""
        if author.set_count and author.paid_set_count == author.set_count:
            return "all"
        if author.paid_set_count:
            return "some"
        return "none"
