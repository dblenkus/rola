"""List a contest's authors to its managers at /api/v1/contest-authors."""

import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext

from rola.entries.models import Author
from tests.reports.conftest import enter, upload

pytestmark = pytest.mark.django_db

URL = "/api/v1/contest-authors"
ROW_FIELDS = {
    "id",
    "first_name",
    "last_name",
    "club",
    "school",
    "themes",
    "photos",
    "submissions",
    "paid",
}


def authors(client, contest, **params):
    return client.get(URL, {"contest": contest.pk, **params})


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
def test_only_the_contests_managers_list_its_authors(report, client_as, role, status):
    response = authors(client_as(role), report.contest)
    assert response.status_code == status, response.data


def test_the_contest_filter_is_required(report):
    response = report.client.get(URL)
    assert response.status_code == 400
    assert list(response.data) == ["contest"]


@pytest.mark.parametrize("value", ["abc", "1.5", "99999999999999999999999"])
def test_a_malformed_contest_answers_400(report, value):
    response = report.client.get(URL, {"contest": value})
    assert response.status_code == 400, response.content
    assert list(response.data) == ["contest"]


def test_an_unknown_contest_answers_404(report):
    assert report.client.get(URL, {"contest": 999999}).status_code == 404


@pytest.mark.parametrize("method", ["post", "put", "patch", "delete"])
def test_authors_are_read_only(report, method):
    response = getattr(report.client, method)(
        f"{URL}?contest={report.contest.pk}", {}, format="json"
    )
    assert response.status_code == 405


def test_rows_count_each_authors_entries_and_payments(report):
    themes, people = report.themes, report.authors
    response = authors(report.client, report.contest)
    assert response.status_code == 200, response.data
    assert response.data["count"] == 3
    # By last name, then first name.
    assert response.data["results"] == [
        {
            "id": people.bob.pk,
            "first_name": "Bob",
            "last_name": "Novak",
            "club": None,
            "school": None,
            "themes": [
                {"theme": themes.nature.pk, "photos": 1, "submissions": 1},
                {"theme": themes.portrait.pk, "photos": 2, "submissions": 1},
            ],
            "photos": 3,
            "submissions": 2,
            # One paid set and one unpaid.
            "paid": "some",
        },
        {
            "id": people.carol.pk,
            "first_name": "Carol",
            "last_name": "Novak",
            "club": None,
            "school": None,
            "themes": [{"theme": themes.nature.pk, "photos": 1, "submissions": 1}],
            "photos": 1,
            "submissions": 1,
            # A set without a payment row; her paid set is in another contest.
            "paid": "none",
        },
        {
            "id": people.alice.pk,
            "first_name": "Alice",
            "last_name": "Zupan",
            "club": "Foto klub",
            "school": "Gimnazija",
            "themes": [
                {"theme": themes.nature.pk, "photos": 3, "submissions": 1},
                {"theme": themes.portrait.pk, "photos": 1, "submissions": 1},
            ],
            "photos": 4,
            "submissions": 2,
            "paid": "all",
        },
    ]


def test_rows_never_carry_private_author_details(report):
    response = authors(report.client, report.contest)
    for row in response.data["results"]:
        assert set(row) == ROW_FIELDS


def test_authors_without_entries_in_the_contest_are_left_out(report):
    Author.objects.create(user=report.world.owner, first_name="Idle")
    response = authors(report.client, report.contest)
    listed = {row["id"] for row in response.data["results"]}
    assert listed == {author.pk for author in vars(report.authors).values()}
    assert report.world.author.pk not in listed


def test_an_author_without_submission_sets_is_unpaid(report):
    author = Author.objects.create(user=report.world.owner, first_name="Loose")
    enter(report.world.owner, author, report.themes.nature)
    response = authors(report.client, report.contest)
    [row] = [row for row in response.data["results"] if row["id"] == author.pk]
    assert row["paid"] == "none"
    assert row["submissions"] == 1


def test_authors_of_another_contest_are_listed_for_its_own_organizer(report, client_as):
    response = authors(client_as("other organizer"), report.elsewhere)
    assert response.status_code == 200, response.data
    [row] = response.data["results"]
    assert row["id"] == report.authors.carol.pk
    assert (row["photos"], row["submissions"], row["paid"]) == (2, 1, "all")


def _namesakes(report, count):
    """Add authors of one name, each with one entry, in id order."""
    created = []
    for _ in range(count):
        author = Author.objects.create(
            user=report.world.owner, first_name="Ana", last_name="Kos"
        )
        submission = enter(report.world.owner, author, report.themes.portrait)
        upload(report.world.owner, author, report.contest, submission, paid=True)
        created.append(author.pk)
    return created


def test_authors_are_paginated_with_namesakes_in_id_order(report):
    namesakes = _namesakes(report, 2)
    first = authors(report.client, report.contest, page_size=2)
    assert first.status_code == 200, first.data
    assert first.data["count"] == 5
    assert [row["id"] for row in first.data["results"]] == namesakes
    assert first.data["previous"] is None
    assert first.data["next"] is not None

    last = authors(report.client, report.contest, page_size=2, page=3)
    assert [row["id"] for row in last.data["results"]] == [report.authors.alice.pk]
    assert last.data["next"] is None


def test_authors_take_a_constant_number_of_queries(report):
    counts = []
    for grown in range(3):
        if grown:
            _namesakes(report, 3)
            author = Author.objects.get(pk=_namesakes(report, 1)[0])
            series = enter(report.world.owner, author, report.themes.nature, photos=3)
            upload(report.world.owner, author, report.contest, series, paid=False)
        with CaptureQueriesContext(connection) as queries:
            response = authors(report.client, report.contest)
        assert response.status_code == 200, response.data
        counts.append(len(queries))
    assert response.data["count"] == 11
    # The contest, the count, the authors and their submissions.
    assert counts == [4, 4, 4]


def test_a_withdrawn_upload_does_not_change_whether_an_author_paid(report):
    alice = report.authors.alice
    submission = enter(alice.user, alice, report.themes.portrait)
    upload(alice.user, alice, report.contest, submission, paid=False)
    submission.delete()

    response = authors(report.client, report.contest)

    assert response.status_code == 200, response.data
    row = next(row for row in response.data["results"] if row["id"] == alice.pk)
    assert row["paid"] == "all"


def listed(response):
    assert response.status_code == 200, response.data
    return [row["id"] for row in response.data["results"]]


@pytest.mark.parametrize(
    ("search", "expected"),
    [
        # First name, last name, club and school, in any case.
        ("bob", ["bob"]),
        ("NOVAK", ["bob", "carol"]),
        ("foto", ["alice"]),
        ("gimnaz", ["alice"]),
        # Every word must match one of the fields.
        ("novak carol", ["carol"]),
        ("klub zupan", ["alice"]),
        ("novak zupan", []),
        # Blank searches are ignored.
        ("", ["bob", "carol", "alice"]),
        ("   ", ["bob", "carol", "alice"]),
    ],
)
def test_the_search_matches_every_word_in_names_club_or_school(
    report, search, expected
):
    response = authors(report.client, report.contest, search=search)
    people = report.authors
    assert listed(response) == [getattr(people, name).pk for name in expected]
    assert response.data["count"] == len(expected)


def test_the_search_leaves_out_mentor_and_email(report):
    for search in ("Mentor", "alice@example.org"):
        assert listed(authors(report.client, report.contest, search=search)) == []


@pytest.mark.parametrize(
    ("paid", "expected"),
    [
        ("all", ["alice"]),
        ("some", ["bob"]),
        # Carol's only set has no payment row.
        ("none", ["carol"]),
        ("", ["bob", "carol", "alice"]),
    ],
)
def test_the_paid_filter_selects_by_the_rows_paid_state(report, paid, expected):
    response = authors(report.client, report.contest, paid=paid)
    assert listed(response) == [getattr(report.authors, name).pk for name in expected]
    assert response.data["count"] == len(expected)
    if paid:
        assert {row["paid"] for row in response.data["results"]} == {paid}


def test_an_author_without_submission_sets_counts_as_unpaid(report):
    author = Author.objects.create(user=report.world.owner, first_name="Loose")
    enter(report.world.owner, author, report.themes.nature)
    response = authors(report.client, report.contest, paid="none")
    # Without a last name, the author sorts first.
    assert listed(response) == [author.pk, report.authors.carol.pk]


def test_search_and_paid_combine(report):
    response = authors(report.client, report.contest, search="novak", paid="some")
    assert listed(response) == [report.authors.bob.pk]
    assert response.data["count"] == 1
    none = authors(report.client, report.contest, search="zupan", paid="none")
    assert listed(none) == []


def test_the_paid_filter_is_paginated_on_the_filtered_count(report):
    _namesakes(report, 3)
    first = authors(report.client, report.contest, paid="all", page_size=2)
    assert first.data["count"] == 4
    assert len(listed(first)) == 2
    assert first.data["next"] is not None


@pytest.mark.parametrize("value", ["maybe", "ALL", "true"])
def test_an_unknown_paid_state_answers_400(report, value):
    response = authors(report.client, report.contest, paid=value)
    assert response.status_code == 400
    assert list(response.data) == ["paid"]
