"""Count a contest's entries, payments and ratings for the contest's managers.

A photo is one :class:`~rola.entries.models.File`, and a submission holds one
photo or, in a series, several. A submission is paid when it is in at least
one paid submission set of its contest. The counts select the paid
submissions with a subquery instead of joining the payments, because a
submission in several paid sets would otherwise count once per set.
"""

from datetime import date
from typing import TypedDict

from django.db.models import (
    Case,
    CharField,
    Count,
    F,
    OuterRef,
    Prefetch,
    Q,
    QuerySet,
    Subquery,
    Value,
    When,
)
from django.db.models.functions import Coalesce, TruncDate
from django.utils import timezone

from rola.contests.models import Contest, Theme
from rola.entries.models import Author, Submission, SubmissionSet
from rola.judging.models import Judge
from rola.payments.models import PAID_SUBMISSION

#: Whether all, some or none of an author's submission sets in a contest are
#: paid, as :func:`contest_authors` annotates it.
PAID_STATES = ("all", "some", "none")


class Totals(TypedDict):
    """The counts of a whole contest."""

    photos: int
    submissions: int
    authors: int
    accounts: int
    submission_sets: int
    paid_submission_sets: int
    paid_submissions: int
    paid_photos: int


class ThemeCounts(TypedDict):
    """The counts of one theme of a contest."""

    id: int
    title: str
    photos: int
    submissions: int
    authors: int
    paid_submissions: int
    paid_photos: int


class JuryCounts(TypedDict):
    """The progress of a contest's jury."""

    judges: int
    ratings: int
    expected_ratings: int


class DailyCount(TypedDict):
    """The submissions entered on one day."""

    date: date
    submissions: int


class ContestStatistics(TypedDict):
    """The statistics of a contest, as :func:`contest_statistics` counts them."""

    totals: Totals
    themes: list[ThemeCounts]
    jury: JuryCounts
    daily: list[DailyCount]


class ContestCounts(TypedDict):
    """The entries of one contest, as :func:`contest_counts` counts them."""

    id: int
    authors: int
    submissions: int
    photos: int


def contest_counts(contests: QuerySet[Contest]) -> QuerySet[Contest, ContestCounts]:
    """Count the authors, submissions and photos of each of the contests.

    The counts are those of :class:`Totals`, paid or not, and a contest
    without entries counts zeros. The rows are ordered by contest id. Each
    count is a subquery of the row's contest, so a page of the rows takes
    one query, whatever its length, and the counts of one contest never
    multiply those of another.

    :param contests: The contests to count.
    """
    entries = (
        Submission.objects.filter(theme__contest=OuterRef("pk"))
        .order_by()
        .values("theme__contest")
    )

    def count(expression: Count) -> Coalesce:
        return Coalesce(Subquery(entries.annotate(count=expression).values("count")), 0)

    return (
        contests.annotate(
            authors=count(Count("author", distinct=True)),
            submissions=count(Count("pk")),
            photos=count(Count("files")),
        )
        .order_by("pk")
        .values("id", "authors", "submissions", "photos")
    )


def paid_submission_ids(contest: Contest) -> QuerySet[Submission, int]:
    """Return the ids of the contest's submissions in a paid set of the contest.

    An id may repeat, once per paid set, so use the result only as an
    ``__in`` subquery.

    :param contest: The contest whose submissions to select.
    """
    # One filter() call, so that the paid set is also a set of this contest.
    return Submission.objects.filter(
        PAID_SUBMISSION, theme__contest=contest, submissionset__contest=contest
    ).values_list("pk", flat=True)


def contest_statistics(contest: Contest) -> ContestStatistics:
    """Count the contest's entries, payments and ratings in five queries.

    The number of queries does not depend on the size of the contest.

    ``themes`` lists every theme of the contest in the theme order, also
    those without entries. ``jury`` counts the ratings that the contest's
    judges gave to paid submissions, and expects one from each judge for
    each paid submission. ``daily`` counts the submissions created on each
    day in the server's time zone, ``TIME_ZONE``, in the order of the days,
    and leaves out the days without any.

    :param contest: The contest to count.
    """
    paid_ids = paid_submission_ids(contest)
    paid = Q(pk__in=paid_ids)
    submissions = Submission.objects.filter(theme__contest=contest)
    # Each count is distinct, because the files join repeats a submission
    # once per photo.
    entry_totals = submissions.aggregate(
        photos=Count("files", distinct=True),
        submissions=Count("pk", distinct=True),
        authors=Count("author", distinct=True),
        paid_submissions=Count("pk", filter=paid, distinct=True),
        paid_photos=Count("files", filter=paid, distinct=True),
    )
    set_totals = SubmissionSet.objects.entered(contest).aggregate(
        accounts=Count("user", distinct=True),
        submission_sets=Count("pk"),
        paid_submission_sets=Count("pk", filter=Q(payment__paid=True)),
    )
    paid_in_theme = Q(submission__pk__in=paid_ids)
    themes = (
        Theme.objects.filter(contest=contest)
        .annotate(
            photos=Count("submission__files", distinct=True),
            submissions=Count("submission", distinct=True),
            authors=Count("submission__author", distinct=True),
            paid_submissions=Count("submission", filter=paid_in_theme, distinct=True),
            paid_photos=Count("submission__files", filter=paid_in_theme, distinct=True),
        )
        .order_by("pk")
        .values(
            "id",
            "title",
            "photos",
            "submissions",
            "authors",
            "paid_submissions",
            "paid_photos",
        )
    )
    jury = Judge.objects.filter(contest=contest).aggregate(
        judges=Count("pk", distinct=True),
        ratings=Count("ratings", filter=Q(ratings__submission__in=paid_ids)),
    )
    daily = (
        submissions.annotate(
            day=TruncDate("created", tzinfo=timezone.get_default_timezone())
        )
        .values("day")
        .annotate(count=Count("pk"))
        .order_by("day")
    )
    totals: Totals = {
        "photos": entry_totals["photos"],
        "submissions": entry_totals["submissions"],
        "authors": entry_totals["authors"],
        "accounts": set_totals["accounts"],
        "submission_sets": set_totals["submission_sets"],
        "paid_submission_sets": set_totals["paid_submission_sets"],
        "paid_submissions": entry_totals["paid_submissions"],
        "paid_photos": entry_totals["paid_photos"],
    }
    return {
        "totals": totals,
        "themes": [ThemeCounts(**theme) for theme in themes],
        "jury": {
            "judges": jury["judges"],
            "ratings": jury["ratings"],
            "expected_ratings": jury["judges"] * totals["paid_submissions"],
        },
        "daily": [{"date": row["day"], "submissions": row["count"]} for row in daily],
    }


def contest_authors(authors: QuerySet[Author], contest: Contest) -> QuerySet[Author]:
    """Select the authors with a submission in the contest, with their counts.

    Each author gets ``set_count`` and ``paid_set_count``, the author's
    submission sets in the contest and the paid ones among them; ``paid``,
    one of :data:`PAID_STATES`: ``"all"`` when the author has sets and all
    of them are paid, ``"some"`` when one or more are, and ``"none"``
    otherwise; and
    ``contest_submissions``, the author's submissions in the contest in the
    theme order, each with ``photo_count``. The authors are ordered by last
    name, first name and id. Listing them takes two queries, whatever their
    number.

    :param authors: The authors to select from.
    :param contest: The contest whose authors to select.
    """
    entered = Submission.objects.filter(theme__contest=contest)
    sets = (
        SubmissionSet.objects.entered(contest)
        .filter(author=OuterRef("pk"))
        .order_by()
        .values("author")
    )
    return (
        authors.filter(pk__in=entered.values("author"))
        .annotate(
            set_count=Coalesce(
                Subquery(sets.annotate(count=Count("pk")).values("count")), 0
            ),
            paid_set_count=Coalesce(
                Subquery(
                    sets.filter(payment__paid=True)
                    .annotate(count=Count("pk"))
                    .values("count")
                ),
                0,
            ),
        )
        .annotate(
            paid=Case(
                When(set_count__gt=0, paid_set_count=F("set_count"), then=Value("all")),
                When(paid_set_count__gt=0, then=Value("some")),
                default=Value("none"),
                output_field=CharField(),
            )
        )
        .prefetch_related(
            Prefetch(
                "submission_set",
                queryset=entered.annotate(photo_count=Count("files")).order_by(
                    "theme", "pk"
                ),
                to_attr="contest_submissions",
            )
        )
        .order_by("last_name", "first_name", "pk")
    )
