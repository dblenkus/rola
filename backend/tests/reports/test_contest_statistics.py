"""Report a contest's counts to its managers at /api/v1/contest-statistics."""

from datetime import UTC, datetime

import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext

from rola.contests.models import Theme
from rola.entries.models import Author, Submission
from rola.judging.models import Judge, Rating
from tests.factories import create_user, organized_contest
from tests.reports.conftest import enter, upload

pytestmark = pytest.mark.django_db


def url(contest):
    return f"/api/v1/contest-statistics/{contest.pk}"


@pytest.mark.parametrize(
    ("role", "status"),
    [
        ("anonymous", 401),
        ("entrant", 404),
        ("other organizer", 404),
        ("organizer", 200),
        ("superuser", 200),
    ],
)
def test_only_the_contests_managers_read_its_statistics(
    report, client_as, role, status
):
    response = client_as(role).get(url(report.contest))
    assert response.status_code == status, response.data


def test_an_unknown_contest_answers_404(report):
    assert report.client.get("/api/v1/contest-statistics/999999").status_code == 404
    response = report.client.get("/api/v1/contest-statistics/1234567890123456789")
    assert response.status_code == 404


def test_there_is_no_list_of_every_contests_statistics(report):
    assert report.client.get("/api/v1/contest-statistics").status_code == 404


@pytest.mark.parametrize("method", ["post", "put", "patch", "delete"])
def test_statistics_are_read_only(report, method):
    response = getattr(report.client, method)(url(report.contest), {}, format="json")
    assert response.status_code == 405


def test_totals_count_photos_submissions_authors_and_payments(report):
    response = report.client.get(url(report.contest))
    assert response.status_code == 200, response.data
    assert response.data["totals"] == {
        # Alice 3 + 1, Bob 1 + 2, Carol 1.
        "photos": 8,
        "submissions": 5,
        "authors": 3,
        # Alice and Bob enter from one account.
        "accounts": 2,
        "submission_sets": 5,
        # Both of Alice's sets and Bob's first one.
        "paid_submission_sets": 3,
        # Alice's series in two paid sets counts once, as does Bob's single
        # photo in a paid and an unpaid set.
        "paid_submissions": 3,
        "paid_photos": 5,
    }


def test_themes_are_counted_in_the_theme_order_with_empty_themes(report):
    themes = report.themes
    response = report.client.get(url(report.contest))
    assert response.data["themes"] == [
        {
            "id": themes.nature.pk,
            "title": "Nature",
            "photos": 5,
            "submissions": 3,
            "authors": 3,
            "paid_submissions": 2,
            "paid_photos": 4,
        },
        {
            "id": themes.portrait.pk,
            "title": "Portrait",
            "photos": 3,
            "submissions": 2,
            "authors": 2,
            "paid_submissions": 1,
            "paid_photos": 1,
        },
        {
            "id": themes.empty.pk,
            "title": "Empty",
            "photos": 0,
            "submissions": 0,
            "authors": 0,
            "paid_submissions": 0,
            "paid_photos": 0,
        },
    ]


def test_jury_counts_ratings_of_paid_submissions_against_the_expected(report):
    response = report.client.get(url(report.contest))
    # Three of the four ratings are of paid submissions; Bob's series is
    # unpaid, so the judges are not expected to rate it.
    assert response.data["jury"] == {
        "judges": 2,
        "ratings": 3,
        "expected_ratings": 6,
    }


def test_a_contest_without_entries_counts_zeros(report):
    contest = organized_contest(report.organizer, title="New")
    empty = Theme.objects.create(contest=contest, title="Open", max_photos=1)

    response = report.client.get(url(contest))

    assert response.status_code == 200, response.data
    assert set(response.data["totals"].values()) == {0}
    assert response.data["themes"] == [
        {
            "id": empty.pk,
            "title": "Open",
            "photos": 0,
            "submissions": 0,
            "authors": 0,
            "paid_submissions": 0,
            "paid_photos": 0,
        }
    ]
    assert response.data["jury"] == {"judges": 0, "ratings": 0, "expected_ratings": 0}
    assert response.data["daily"] == []


def _created(submission, moment):
    Submission.objects.filter(pk=submission.pk).update(created=moment)


@pytest.fixture
def dated(report):
    """Create the report's submissions across two midnights, UTC and Ljubljana."""
    entries = report.submissions
    # Ljubljana is an hour ahead of UTC in March.
    _created(entries.alice_series, datetime(2026, 3, 1, 22, 30, tzinfo=UTC))
    _created(entries.alice_single, datetime(2026, 3, 1, 23, 30, tzinfo=UTC))
    _created(entries.bob_single, datetime(2026, 3, 2, 10, 0, tzinfo=UTC))
    _created(entries.bob_series, datetime(2026, 3, 5, 8, 0, tzinfo=UTC))
    _created(entries.carol_single, datetime(2026, 3, 5, 9, 0, tzinfo=UTC))
    return report


def test_daily_counts_submissions_per_day_and_leaves_out_empty_days(dated):
    response = dated.client.get(url(dated.contest))
    assert response.data["daily"] == [
        {"date": "2026-03-01", "submissions": 2},
        {"date": "2026-03-02", "submissions": 1},
        {"date": "2026-03-05", "submissions": 2},
    ]


def test_daily_days_follow_the_configured_time_zone(dated, settings):
    settings.TIME_ZONE = "Europe/Ljubljana"
    response = dated.client.get(url(dated.contest))
    # 23:30 UTC on 1 March is 00:30 on 2 March in Ljubljana.
    assert response.data["daily"] == [
        {"date": "2026-03-01", "submissions": 1},
        {"date": "2026-03-02", "submissions": 2},
        {"date": "2026-03-05", "submissions": 2},
    ]


def _grow(report, index):
    """Add an author with a paid series, an unpaid entry, a judge and a rating."""
    contest = report.contest
    owner = report.world.owner
    author = Author.objects.create(user=owner, first_name=f"Grown {index}")
    theme = Theme.objects.create(contest=contest, title=f"Grown {index}", max_photos=4)
    paid = enter(owner, author, theme, photos=2)
    unpaid = enter(owner, author, report.themes.nature)
    upload(owner, author, contest, paid, paid=True)
    upload(owner, author, contest, paid, unpaid)
    judge = Judge.objects.create(contest=contest, judge=create_user(f"judge{index}"))
    Rating.objects.create(judge=judge, submission=paid, rating=3)


def test_statistics_take_a_constant_number_of_queries(report):
    counts = []
    for grown in range(3):
        if grown:
            _grow(report, grown)
        with CaptureQueriesContext(connection) as queries:
            response = report.client.get(url(report.contest))
        assert response.status_code == 200, response.data
        counts.append(len(queries))
    assert response.data["totals"]["submissions"] == 9
    assert len(response.data["themes"]) == 5
    assert response.data["jury"]["judges"] == 4
    # The contest and five counts.
    assert counts == [6, 6, 6]


def test_a_withdrawn_upload_counts_no_set_or_account(report):
    # Deleting an upload's only submission keeps its set, empty.
    entrant = create_user("withdrawn")
    author = Author.objects.create(user=entrant, first_name="Dan", last_name="Kos")
    submission = enter(entrant, author, report.themes.nature)
    upload(entrant, author, report.contest, submission, paid=True)
    submission.delete()

    response = report.client.get(url(report.contest))

    assert response.status_code == 200, response.data
    totals = response.data["totals"]
    assert (totals["accounts"], totals["submission_sets"]) == (2, 5)
    assert totals["paid_submission_sets"] == 3
