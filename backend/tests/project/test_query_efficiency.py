"""Keep list serialization queries bounded as related data grows."""

import hashlib
from datetime import timedelta
from types import SimpleNamespace

import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone
from rest_framework.test import APIClient

from rola.accounts.models import Location
from rola.contests.models import Organizer, Theme
from rola.entries.models import Author, SubmissionSet
from rola.judging.models import (
    AuthorReward,
    Judge,
    Rating,
    SubmissionReward,
    ThemeResults,
)
from rola.payments.models import Payment
from tests.factories import (
    create_user,
    organized_contest,
    pay,
    photo,
    submitted,
)

pytestmark = pytest.mark.django_db


def _entry(world, judge, index):
    author = Author.objects.create(
        user=world.owner, first_name=f"Author {index}", last_name="Photographer"
    )
    theme = Theme.objects.create(
        contest=world.contest, title=f"Theme {index}", max_photos=4
    )
    submission = submitted(world, author=author, theme=theme, title=f"Photo {index}")
    files = [photo(world.owner), photo(world.owner)]
    submission.files.add(*files)
    group = SubmissionSet.objects.create(
        user=world.owner, author=author, contest=world.contest
    )
    group.submissions.add(submission)
    Payment.objects.create(submission_set=group, paid=True)
    Rating.objects.create(
        user=world.owner, judge=judge, submission=submission, rating=5
    )
    return SimpleNamespace(
        author=author, theme=theme, submission=submission, group=group, files=files
    )


def _assert_submission(data, entry, email, *, with_author=True):
    assert data["id"] == entry.submission.pk
    assert data["title"] == entry.submission.title
    assert data["theme"] == entry.theme.pk
    if with_author:
        assert data["author"]["id"] == entry.author.pk
        assert data["author"]["first_name"] == entry.author.first_name
        assert data["author"]["email"] == email
    else:
        assert "author" not in data
    assert [item["id"] for item in data["files"]] == [file.pk for file in entry.files]
    assert all(item["file"] and item["thumbnail"] for item in data["files"])


@pytest.mark.parametrize(
    "endpoint",
    [
        "contests",
        "contests?managed=true",
        "submissions",
        "submission-sets",
        "judging/contests",
        "judging/submissions",
    ],
)
def test_list_queries_do_not_grow_with_related_objects(world, endpoint):
    """Adding related rows preserves response content and the query budget."""
    judge = Judge.objects.create(judge=world.owner, contest=world.contest)
    if endpoint == "submission-sets":
        world.client.force_authenticate(world.admin)
    if endpoint == "contests?managed=true":
        organizer = create_user("organizer", organizer=True)
        Organizer.objects.create(contest=world.contest, organizer=organizer)
        organized_contest(create_user("elsewhere", organizer=True))
        world.client.force_authenticate(organizer)
    entries = []
    query_counts = []
    for count in (1, 4):
        start = len(entries)
        entries.extend(_entry(world, judge, i) for i in range(start, start + count))
        with CaptureQueriesContext(connection) as queries:
            response = world.client.get(f"/api/v1/{endpoint}")
        assert response.status_code == 200, response.data
        query_counts.append(len(queries))
        data = response.data["results"]

        if endpoint in ("contests", "contests?managed=true", "judging/contests"):
            assert [item["id"] for item in data] == [world.contest.pk]
            themes = data[0]["themes"]
            assert [theme["id"] for theme in themes] == [
                world.theme.pk,
                *[entry.theme.pk for entry in entries],
            ]
            if endpoint == "judging/contests":
                assert [theme["submission_count"] for theme in themes] == [
                    0,
                    *[1 for _ in entries],
                ]
                assert [theme["rating_count"] for theme in themes] == [
                    0,
                    *[1 for _ in entries],
                ]
            else:
                assert all("submission_count" not in theme for theme in themes)
        elif endpoint == "submission-sets":
            assert [item["id"] for item in data] == [
                entry.group.pk for entry in entries
            ]
            for item, entry in zip(data, entries, strict=True):
                assert item["author"]["id"] == entry.author.pk
                assert item["author"]["email"] == world.owner.email
                assert item["contest"] == world.contest.pk
                assert len(item["submissions"]) == 1
                _assert_submission(item["submissions"][0], entry, world.owner.email)
        else:
            expected = entries
            if endpoint == "judging/submissions":
                expected = sorted(
                    entries,
                    key=lambda entry: hashlib.sha1(
                        f"{entry.submission.pk}{world.owner.pk}".encode()
                    ).hexdigest(),
                )
            assert [item["id"] for item in data] == [
                entry.submission.pk for entry in expected
            ]
            for item, entry in zip(data, expected, strict=True):
                _assert_submission(
                    item, entry, None, with_author=endpoint != "judging/submissions"
                )

    assert query_counts[1] == query_counts[0]


def test_judging_counts_keep_payments_and_judges_independent(world):
    """Paid-set joins and other judges cannot multiply the rating count."""
    judge = Judge.objects.create(judge=world.owner, contest=world.contest)
    other_judge = Judge.objects.create(judge=world.other, contest=world.contest)
    first, second, unpaid = (submitted(world) for _ in range(3))
    for submission in (first, first, second):
        group = SubmissionSet.objects.create(
            user=world.owner, author=world.author, contest=world.contest
        )
        group.submissions.add(submission)
        Payment.objects.create(submission_set=group, paid=True)
    for submission in (first, unpaid):
        Rating.objects.create(
            user=world.owner, judge=judge, submission=submission, rating=5
        )
    for submission in (first, second):
        Rating.objects.create(
            user=world.other, judge=other_judge, submission=submission, rating=3
        )
    empty = Theme.objects.create(contest=world.contest, title="Empty", max_photos=4)

    response = world.client.get("/api/v1/judging/contests")
    assert response.status_code == 200, response.data
    themes = response.data["results"][0]["themes"]
    assert [theme["id"] for theme in themes] == [world.theme.pk, empty.pk]
    assert [theme["submission_count"] for theme in themes] == [3, 0]
    assert [theme["rating_count"] for theme in themes] == [2, 0]


@pytest.mark.parametrize("detail", [False, True])
def test_contest_reads_load_their_themes_in_one_query(
    world, detail, django_assert_num_queries
):
    """A contest list or detail reads its page and then all its themes at once."""
    for index in range(3):
        theme = Theme.objects.create(
            contest=world.contest, title=f"Theme {index}", max_photos=4
        )
        pay(submitted(world, theme=theme))
    path = f"/api/v1/contests/{world.contest.pk}" if detail else "/api/v1/contests"

    with django_assert_num_queries(2 if detail else 3):
        response = APIClient().get(path)

    assert response.status_code == 200, response.data


def _rewarded_result(world, judge, index):
    """Publish an accepted and an unrated entry of a newly rewarded author."""
    author = Author.objects.create(user=world.owner, first_name=f"Author {index}")
    AuthorReward.objects.create(author=author, theme=world.theme, label="Best author")
    for rating in (5, None):
        submission = submitted(world, author=author)
        submission.files.add(photo(world.owner))
        pay(submission)
        if rating:
            Rating.objects.create(judge=judge, submission=submission, rating=rating)
        SubmissionReward.objects.create(submission=submission, kind=1, label="Gold")


def test_published_result_queries_do_not_grow_with_submissions(world):
    """Result authors, their countries, rewards and files are loaded up front."""
    world.owner.location = Location.objects.create(
        country="Slovenia", city="Ljubljana", address="", postal_code=""
    )
    world.owner.save()
    judge = Judge.objects.create(judge=world.other, contest=world.contest)
    ThemeResults.objects.create(theme=world.theme, accepted_threshold=3)
    world.contest.publish_date = timezone.now() - timedelta(seconds=1)
    world.contest.save()
    client = APIClient()
    queries_by_filter = {"all": {}, "theme": {"theme": world.theme.pk}}
    query_counts = {name: [] for name in queries_by_filter}
    created = 0
    for count in (1, 4):
        for index in range(created, created + count):
            _rewarded_result(world, judge, index)
        created += count
        for name, query in queries_by_filter.items():
            with CaptureQueriesContext(connection) as queries:
                response = client.get("/api/v1/results/submissions", query)
            assert response.status_code == 200, response.data
            query_counts[name].append(len(queries))
            rows = response.json()["results"]
            assert [row["accepted"] for row in rows] == [True, False] * created
            for row in rows:
                assert row["author"]["country"] == "Slovenia"
                assert row["author"]["reward"] == "Best author"
                assert row["author"]["reward_theme"] == world.theme.pk
                assert row["reward_label"] == "Gold"
                assert (
                    len(row["files"]) == 1 if row["accepted"] else row["files"] is None
                )

    # The page count, the rows, their files and their rewards.
    assert query_counts == {name: [4, 4] for name in queries_by_filter}
