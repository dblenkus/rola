"""List the entry counts of the managed contests at /api/v1/contest-statistics."""

import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext

from rola.contests.models import Theme
from rola.entries.models import Author
from tests.factories import CLUB_HOST, api_client, create_user, organized_contest
from tests.reports.conftest import enter, upload

pytestmark = pytest.mark.django_db

URL = "/api/v1/contest-statistics"


def counts(contest, authors, submissions, photos):
    return {
        "id": contest.pk,
        "authors": authors,
        "submissions": submissions,
        "photos": photos,
    }


def test_the_list_counts_authors_submissions_and_photos(report):
    response = report.client.get(URL)

    assert response.status_code == 200, response.data
    # Alice 3 + 1 photos in two themes, counted once as an author; Bob 1 + 2;
    # Carol 1. Paid or not, every entry counts.
    assert response.data["results"] == [counts(report.contest, 3, 5, 8)]
    assert response.data["count"] == 1


def test_a_contest_without_entries_is_listed_with_zeros(report):
    contest = organized_contest(report.organizer, title="New")
    Theme.objects.create(contest=contest, title="Open", max_photos=1)

    response = report.client.get(URL)

    assert response.data["results"] == [
        counts(report.contest, 3, 5, 8),
        counts(contest, 0, 0, 0),
    ]


def test_a_superuser_lists_every_contest_in_the_order_of_ids(report):
    response = api_client(report.world.admin).get(URL)

    assert response.status_code == 200, response.data
    # Carol's series of two in the other contest.
    assert response.data["results"] == [
        counts(report.contest, 3, 5, 8),
        counts(report.elsewhere, 1, 1, 2),
    ]


@pytest.mark.parametrize(
    ("role", "listed"),
    [
        ("entrant", []),
        ("other organizer", ["elsewhere"]),
        ("organizer", ["contest"]),
        ("superuser", ["contest", "elsewhere"]),
    ],
)
def test_the_list_holds_only_the_contests_the_caller_manages(
    report, client_as, role, listed
):
    response = client_as(role).get(URL)

    assert response.status_code == 200, response.data
    assert [row["id"] for row in response.data["results"]] == [
        getattr(report, name).pk for name in listed
    ]


def test_the_list_answers_401_without_a_login_token(report, client_as):
    assert client_as("anonymous").get(URL).status_code == 401


@pytest.mark.parametrize("method", ["post", "put", "patch", "delete"])
def test_the_list_is_read_only(report, method):
    response = getattr(report.client, method)(URL, {}, format="json")
    assert response.status_code == 405


def test_the_list_is_paginated(report):
    contest = organized_contest(report.organizer, title="New")

    first = report.client.get(URL, {"page_size": 1})
    second = report.client.get(URL, {"page_size": 1, "page": 2})

    assert first.data["count"] == 2
    assert first.data["results"] == [counts(report.contest, 3, 5, 8)]
    assert first.data["next"] is not None
    assert second.data["results"] == [counts(contest, 0, 0, 0)]
    assert second.data["next"] is None


@pytest.mark.parametrize("superuser", [False, True])
def test_the_list_leaves_out_another_sites_contests(report, club_site, superuser):
    report.contest.site = club_site
    report.contest.save(update_fields=["site"])
    account = report.world.admin if superuser else report.organizer

    on_main = api_client(account).get(URL)
    on_club = api_client(account, host=CLUB_HOST).get(URL)

    main_ids = [report.elsewhere.pk] if superuser else []
    assert [row["id"] for row in on_main.data["results"]] == main_ids
    assert on_club.data["results"] == [counts(report.contest, 3, 5, 8)]


def _contest_with_entries(organizer, index):
    """Create a contest of the organizer with a series and a single entry."""
    contest = organized_contest(organizer, title=f"Grown {index}")
    theme = Theme.objects.create(contest=contest, title="Open", max_photos=4)
    entrant = create_user(f"entrant{index}")
    author = Author.objects.create(user=entrant, first_name=f"Author {index}")
    series = enter(entrant, author, theme, photos=3)
    single = enter(entrant, author, theme)
    upload(entrant, author, contest, series, single, paid=True)
    return contest


def test_the_list_takes_a_constant_number_of_queries(report):
    grown = []
    queries = []
    for index in range(4):
        if index:
            grown.append(_contest_with_entries(report.organizer, index))
        with CaptureQueriesContext(connection) as captured:
            response = report.client.get(URL)
        assert response.status_code == 200, response.data
        queries.append(len(captured))

    assert response.data["results"] == [
        counts(report.contest, 3, 5, 8),
        *(counts(contest, 1, 2, 4) for contest in grown),
    ]
    # The page's count and its rows, whatever the number of contests.
    assert queries == [2, 2, 2, 2]


def test_an_organizer_of_no_contest_gets_an_empty_list(report):
    idle = create_user("idle", organizer=True)

    response = api_client(idle).get(URL)

    assert response.status_code == 200, response.data
    assert response.data == {
        "count": 0,
        "next": None,
        "previous": None,
        "results": [],
    }
