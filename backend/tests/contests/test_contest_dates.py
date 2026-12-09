"""Let a contest's values change only while its stage leaves them open."""

from datetime import timedelta

import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone
from rest_framework.test import APIClient

from rola.contests.models import Contest
from tests.factories import create_user, organized_contest

pytestmark = pytest.mark.django_db

CONTESTS = "/api/v1/contests"

#: The themes of a new contest.
THEMES = [{"title": "Nature", "max_photos": 4}]

#: The start, end and publish dates of each stage, in days from now.
STAGES = {
    "upcoming": (1, 2, 3),
    "open": (-1, 1, 2),
    "judging": (-2, -1, 1),
    "published": (-3, -2, -1),
}

TEXTS = {
    "title": "Changed",
    "description": "Changed",
    "notice_html": "<p>Changed</p>",
    "confirmation_html": "<p>Changed</p>",
}

ENTRANT_DETAILS = [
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

#: A valid new value of each photograph limit, which no contest has yet.
PHOTO_LIMITS = {
    "max_file_size": 1_000_000,
    "min_long_edge": 2000,
    "max_long_edge": 3000,
    "min_short_edge": 1000,
}

#: The fields besides the texts that each stage leaves open.
OPEN_FIELDS = {
    "upcoming": {"start_date", "end_date", "publish_date", *ENTRANT_DETAILS},
    "open": {"end_date", "publish_date"},
    "judging": {"publish_date"},
    "published": set(),
}

FROZEN = {
    "start_date": "The contest has started, so its start date can no longer change.",
    "end_date": "Entries have closed, so the end date can no longer change.",
    "publish_date": (
        "The results are published, so the publish date can no longer change."
    ),
    **dict.fromkeys(
        ENTRANT_DETAILS,
        "The contest has started, so what it asks of entrants can no longer change.",
    ),
}


def detail(contest):
    """Return the API path of the contest."""
    return f"{CONTESTS}/{contest.pk}"


def days(count):
    """Return the moment ``count`` days from now."""
    return timezone.now() + timedelta(days=count)


@pytest.fixture
def organizer(db):
    """Create an organizer."""
    return create_user("organizer", organizer=True)


@pytest.fixture
def client(organizer):
    """Return an API client of the organizer."""
    client = APIClient()
    client.force_authenticate(organizer)
    return client


def contest_in(stage, organizer, **fields):
    """Create a contest of the organizer in the given stage."""
    start, end, publish = (days(count) for count in STAGES[stage])
    return organized_contest(
        organizer, start_date=start, end_date=end, publish_date=publish, **fields
    )


def change_of(contest, name):
    """Return a new value for the field that keeps the dates in order.

    The start date moves to an hour from now, the others an hour later, so
    each one is in the future unless its stage keeps it fixed. A flag is
    ticked, together with its visibility for a required field, and a
    photograph limit set.
    """
    if name == "start_date":
        return {name: timezone.now() + timedelta(hours=1)}
    if name in ("end_date", "publish_date"):
        return {name: getattr(contest, name) + timedelta(hours=1)}
    if name in PHOTO_LIMITS:
        return {name: PHOTO_LIMITS[name]}
    if name.endswith("_required") and name != "date_of_birth_required":
        return {name: True, name.replace("_required", "_visible"): True}
    return {name: True}


def stored(contest):
    """Return the contest's stored values."""
    return Contest.objects.filter(pk=contest.pk).values().get()


@pytest.mark.parametrize("stage", STAGES)
@pytest.mark.parametrize("name", list(TEXTS))
def test_the_texts_change_in_every_stage(client, organizer, stage, name):
    contest = contest_in(stage, organizer)

    response = client.patch(detail(contest), {name: TEXTS[name]}, format="json")

    assert response.status_code == 200, response.data
    assert stored(contest)[name] == TEXTS[name]


@pytest.mark.parametrize("stage", STAGES)
@pytest.mark.parametrize(
    "name", ["start_date", "end_date", "publish_date", *ENTRANT_DETAILS]
)
def test_the_stage_decides_which_dates_and_details_change(
    client, organizer, stage, name
):
    contest = contest_in(stage, organizer)
    before = stored(contest)
    change = change_of(contest, name)

    response = client.patch(detail(contest), change, format="json")

    if name in OPEN_FIELDS[stage]:
        assert response.status_code == 200, response.data
        for field, value in change.items():
            assert stored(contest)[field] == value
    else:
        assert response.status_code == 400
        assert response.json()[name] == [FROZEN[name]]
        assert stored(contest) == before


@pytest.mark.parametrize(
    ("stage", "name"),
    [
        ("upcoming", "end_date"),
        ("open", "end_date"),
        ("open", "publish_date"),
        ("judging", "publish_date"),
    ],
)
def test_an_end_or_publish_date_can_only_move_into_the_future(
    client, organizer, stage, name
):
    contest = contest_in(stage, organizer)
    past = (timezone.now() - timedelta(minutes=1)).isoformat()

    response = client.patch(detail(contest), {name: past}, format="json")

    assert response.status_code == 400
    assert response.json() == {name: ["The date must be in the future."]}


def test_an_upcoming_contest_may_move_its_start_into_the_past(client, organizer):
    contest = contest_in("upcoming", organizer)
    start = timezone.now() - timedelta(hours=1)

    response = client.patch(
        detail(contest), {"start_date": start.isoformat()}, format="json"
    )

    assert response.status_code == 200, response.data
    assert stored(contest)["start_date"] == start


@pytest.mark.parametrize("stage", STAGES)
def test_stored_values_may_be_sent_back_in_every_stage(client, organizer, stage):
    contest = contest_in(stage, organizer, club_visible=True)
    body = APIClient().get(detail(contest)).json()
    sent = {
        name: body[name]
        for name in ("start_date", "end_date", "publish_date", *ENTRANT_DETAILS)
    }

    response = client.patch(
        detail(contest), {**sent, "title": "Changed"}, format="json"
    )

    assert response.status_code == 200, response.data
    assert stored(contest)["title"] == "Changed"


@pytest.mark.parametrize(
    ("change", "errors"),
    [
        (
            {"end_date": 0.5},
            {"end_date": ["The end date must be after the start date."]},
        ),
        (
            {"start_date": 2.5},
            {"start_date": ["The start date must be before the end date."]},
        ),
        (
            {"publish_date": 1.5},
            {"publish_date": ["The results cannot be published before the end date."]},
        ),
        (
            {"end_date": 3.5},
            {"end_date": ["The end date cannot be after the results are published."]},
        ),
        (
            {"start_date": 4, "end_date": 3.5},
            {
                "end_date": [
                    "The end date must be after the start date.",
                    "The end date cannot be after the results are published.",
                ]
            },
        ),
    ],
)
def test_changed_dates_stay_in_order(client, organizer, change, errors):
    contest = contest_in("upcoming", organizer)
    before = stored(contest)

    response = client.patch(
        detail(contest),
        {name: days(count).isoformat() for name, count in change.items()},
        format="json",
    )

    assert response.status_code == 400
    assert response.json() == errors
    assert stored(contest) == before


def test_the_results_may_be_published_at_the_end_date(client, organizer):
    contest = contest_in("upcoming", organizer)

    response = client.patch(
        detail(contest), {"publish_date": contest.end_date.isoformat()}, format="json"
    )

    assert response.status_code == 200, response.data
    assert stored(contest)["publish_date"] == contest.end_date


@pytest.mark.parametrize(
    ("dates", "errors"),
    [
        ((-3, -1, 2), {"end_date": ["The end date must be in the future."]}),
        ((1, 1, 3), {"end_date": ["The end date must be after the start date."]}),
        (
            (1, 3, 2),
            {"publish_date": ["The results cannot be published before the end date."]},
        ),
    ],
)
def test_a_new_contest_ends_in_the_future_with_its_dates_in_order(
    client, dates, errors
):
    now = timezone.now()
    start, end, publish = (now + timedelta(days=count) for count in dates)

    response = client.post(
        CONTESTS,
        {
            "title": "New",
            "start_date": start.isoformat(),
            "end_date": end.isoformat(),
            "publish_date": publish.isoformat(),
            "themes": THEMES,
        },
        format="json",
    )

    assert response.status_code == 400
    assert response.json() == errors
    assert not Contest.objects.exists()


def test_a_new_contest_may_start_in_the_past(client):
    start = timezone.now() - timedelta(hours=10)

    response = client.post(
        CONTESTS,
        {
            "title": "New",
            "start_date": start.isoformat(),
            "end_date": days(2).isoformat(),
            "publish_date": days(3).isoformat(),
            "themes": THEMES,
        },
        format="json",
    )

    assert response.status_code == 201, response.data
    assert Contest.objects.get(pk=response.data["id"]).start_date == start


def test_a_new_contest_may_publish_its_results_at_the_end_date(client):
    end = days(2).isoformat()

    response = client.post(
        CONTESTS,
        {
            "title": "New",
            "start_date": days(1).isoformat(),
            "end_date": end,
            "publish_date": end,
            "themes": THEMES,
        },
        format="json",
    )

    assert response.status_code == 201, response.data


@pytest.mark.parametrize("dates", [(-3, 2, -1), (-1, 2, 1)])
def test_texts_of_a_contest_published_before_its_end_stay_editable(
    client, organizer, dates
):
    start, end, publish = (days(count) for count in dates)
    contest = organized_contest(
        organizer, start_date=start, end_date=end, publish_date=publish
    )

    response = client.patch(detail(contest), {"title": "Changed"}, format="json")

    assert response.status_code == 200, response.data
    assert stored(contest)["title"] == "Changed"


def test_a_start_date_change_of_a_contest_published_before_its_end_is_allowed(
    client, organizer
):
    contest = organized_contest(
        organizer, start_date=days(1), end_date=days(3), publish_date=days(2)
    )
    start = days(0.5)

    response = client.patch(
        detail(contest), {"start_date": start.isoformat()}, format="json"
    )

    assert response.status_code == 200, response.data
    after = stored(contest)
    assert after["start_date"] == start
    assert (after["end_date"], after["publish_date"]) == (
        contest.end_date,
        contest.publish_date,
    )


def test_a_contest_published_before_its_end_keeps_its_dates(client, organizer):
    contest = organized_contest(
        organizer, start_date=days(-3), end_date=days(2), publish_date=days(-1)
    )
    before = stored(contest)

    response = client.patch(
        detail(contest),
        {"end_date": days(3).isoformat(), "publish_date": days(4).isoformat()},
        format="json",
    )

    assert response.status_code == 400
    assert response.json() == {
        "end_date": [FROZEN["end_date"]],
        "publish_date": [FROZEN["publish_date"]],
    }
    assert stored(contest) == before


@pytest.mark.skipif(
    connection.vendor != "postgresql", reason="Row locks need PostgreSQL."
)
def test_a_change_locks_the_contest_row(client, organizer):
    contest = contest_in("upcoming", organizer)

    with CaptureQueriesContext(connection) as queries:
        response = client.patch(detail(contest), {"title": "Changed"}, format="json")

    assert response.status_code == 200, response.data
    locks = [
        query["sql"]
        for query in queries
        if 'FROM "contests_contest"' in query["sql"] and "FOR UPDATE" in query["sql"]
    ]
    assert len(locks) == 1
