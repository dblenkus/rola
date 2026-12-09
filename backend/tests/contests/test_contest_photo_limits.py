"""Keep a contest's photograph limits within the upload's hard limits and in order."""

from datetime import timedelta

import pytest
from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction
from django.utils import timezone
from rest_framework.test import APIClient

from rola.contests.models import Contest, PhotoLimits
from tests.factories import create_user, organized_contest

pytestmark = pytest.mark.django_db

CONTESTS = "/api/v1/contests"

#: The upload's hard limits in the settings.
MAX_SIZE = 10_485_760
MAX_EDGE = 6000

LIMITS = ["max_file_size", "min_long_edge", "max_long_edge", "min_short_edge"]

ABOVE_THE_CEILING = {
    "max_file_size": "The largest file size can be at most 10,485,760 bytes.",
    "max_long_edge": "The maximum long edge can be at most 6,000 px.",
}


def detail(contest):
    """Return the API path of the contest."""
    return f"{CONTESTS}/{contest.pk}"


def contest_with(**limits):
    """Return an unsaved contest that is open for entries, with the given limits."""
    now = timezone.now()
    return Contest(
        title="Salon",
        start_date=now - timedelta(days=1),
        end_date=now + timedelta(days=1),
        publish_date=now + timedelta(days=2),
        notice_html="<p>Notice</p>",
        confirmation_html="<p>Thanks</p>",
        **limits,
    )


def stored_limits(contest):
    """Return the contest's stored photograph limits."""
    return Contest.objects.filter(pk=contest.pk).values(*LIMITS).get()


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


def upcoming(organizer, **limits):
    """Create an upcoming contest of the organizer with the given limits."""
    now = timezone.now()
    return organized_contest(
        organizer,
        start_date=now + timedelta(days=1),
        end_date=now + timedelta(days=2),
        publish_date=now + timedelta(days=3),
        **limits,
    )


def new_contest(**limits):
    """Return a creation request for an upcoming contest with the given limits."""
    now = timezone.now()
    return {
        "title": "New",
        "start_date": (now + timedelta(days=1)).isoformat(),
        "end_date": (now + timedelta(days=2)).isoformat(),
        "publish_date": (now + timedelta(days=3)).isoformat(),
        "themes": [{"title": "Nature", "max_photos": 4}],
        **limits,
    }


def test_a_contest_without_limits_takes_the_hard_limits():
    assert contest_with().photo_limits() == PhotoLimits(
        max_file_size=MAX_SIZE,
        min_long_edge=None,
        max_long_edge=MAX_EDGE,
        min_short_edge=None,
    )


def test_a_contest_with_limits_takes_its_own():
    contest = contest_with(
        max_file_size=1000, min_long_edge=200, max_long_edge=300, min_short_edge=100
    )

    assert contest.photo_limits() == PhotoLimits(
        max_file_size=1000, min_long_edge=200, max_long_edge=300, min_short_edge=100
    )


def test_unset_maximums_follow_the_settings(settings):
    settings.ENTRIES_MAX_UPLOAD_SIZE = 1000
    settings.ENTRIES_MAX_UPLOAD_RESOLUTION = 500

    limits = contest_with().photo_limits()

    assert (limits.max_file_size, limits.max_long_edge) == (1000, 500)


@pytest.mark.parametrize(
    ("limits", "name"),
    [
        ({"min_long_edge": 3001, "max_long_edge": 3000}, "min_long_edge"),
        ({"min_short_edge": 3001, "max_long_edge": 3000}, "min_short_edge"),
    ],
)
def test_the_database_refuses_a_minimum_above_the_maximum(limits, name):
    with pytest.raises(IntegrityError, match=name), transaction.atomic():
        contest_with(**limits).save()
    assert not Contest.objects.exists()


@pytest.mark.parametrize(
    "limits",
    [
        {"min_long_edge": 3000, "max_long_edge": 3000},
        {"min_short_edge": 3000, "max_long_edge": 3000},
        {"min_long_edge": 9000},
        {"max_long_edge": 1},
    ],
)
def test_the_database_accepts_a_minimum_up_to_the_maximum_or_alone(limits):
    contest_with(**limits).save()

    assert Contest.objects.values(*limits).get() == limits


@pytest.mark.parametrize(
    ("limits", "errors"),
    [
        ({"max_file_size": MAX_SIZE + 1}, ABOVE_THE_CEILING),
        ({"max_long_edge": MAX_EDGE + 1}, ABOVE_THE_CEILING),
        (
            {"min_long_edge": MAX_EDGE + 1},
            {
                "min_long_edge": "The minimum long edge cannot be above the maximum "
                "long edge, 6,000 px."
            },
        ),
        (
            {"min_short_edge": 2001, "max_long_edge": 2000},
            {
                "min_short_edge": "The minimum short edge cannot be above the "
                "maximum long edge, 2,000 px."
            },
        ),
        (
            {"min_long_edge": 2001, "max_long_edge": 2000},
            {
                "min_long_edge": "The minimum long edge cannot be above the maximum "
                "long edge, 2,000 px."
            },
        ),
    ],
)
def test_validation_keeps_the_limits_within_the_hard_limits_and_in_order(
    limits, errors
):
    with pytest.raises(ValidationError) as error:
        contest_with(**limits).full_clean()

    expected = {name: [errors[name]] for name in limits if name in errors}
    assert error.value.message_dict == expected


@pytest.mark.parametrize("name", LIMITS)
def test_validation_refuses_a_limit_of_zero(name):
    with pytest.raises(ValidationError) as error:
        contest_with(**{name: 0}).full_clean()

    assert list(error.value.message_dict) == [name]


def test_validation_accepts_the_hard_limits():
    contest_with(
        max_file_size=MAX_SIZE,
        min_long_edge=MAX_EDGE,
        max_long_edge=MAX_EDGE,
        min_short_edge=MAX_EDGE,
    ).full_clean()


def test_an_organizer_sets_and_reads_the_limits(client):
    limits = {
        "max_file_size": 3_145_728,
        "min_long_edge": 2000,
        "max_long_edge": 3000,
        "min_short_edge": 1200,
    }

    response = client.post(CONTESTS, new_contest(**limits), format="json")

    assert response.status_code == 201, response.data
    contest = Contest.objects.get(pk=response.data["id"])
    assert stored_limits(contest) == limits
    body = APIClient().get(detail(contest)).json()
    assert {name: body[name] for name in LIMITS} == limits


def test_a_new_contest_without_limits_reads_them_as_null(client):
    response = client.post(CONTESTS, new_contest(), format="json")

    assert response.status_code == 201, response.data
    body = APIClient().get(detail(Contest.objects.get())).json()
    assert {name: body[name] for name in LIMITS} == dict.fromkeys(LIMITS)


def test_null_clears_a_limit(client, organizer):
    contest = upcoming(organizer, min_long_edge=2500, max_file_size=1_000_000)

    response = client.patch(
        detail(contest), {"min_long_edge": None, "max_file_size": None}, format="json"
    )

    assert response.status_code == 200, response.data
    assert response.data["min_long_edge"] is None
    assert stored_limits(contest) == dict.fromkeys(LIMITS)


@pytest.mark.parametrize(
    ("limits", "errors"),
    [
        (
            {"max_file_size": MAX_SIZE + 1, "max_long_edge": MAX_EDGE + 1},
            {name: [message] for name, message in ABOVE_THE_CEILING.items()},
        ),
        (
            {"min_long_edge": 3001, "max_long_edge": 3000, "min_short_edge": 3001},
            {
                "min_long_edge": [
                    "The minimum long edge cannot be above the maximum long edge, "
                    "3,000 px."
                ],
                "min_short_edge": [
                    "The minimum short edge cannot be above the maximum long edge, "
                    "3,000 px."
                ],
            },
        ),
    ],
)
def test_a_new_contest_keeps_its_limits_within_the_hard_limits_and_in_order(
    client, limits, errors
):
    response = client.post(CONTESTS, new_contest(**limits), format="json")

    assert response.status_code == 400
    assert response.json() == errors
    assert not Contest.objects.exists()


def test_a_changed_minimum_stays_within_the_stored_maximum(client, organizer):
    contest = upcoming(organizer, max_long_edge=3000)

    response = client.patch(detail(contest), {"min_long_edge": 3001}, format="json")

    assert response.status_code == 400
    assert response.json() == {
        "min_long_edge": [
            "The minimum long edge cannot be above the maximum long edge, 3,000 px."
        ]
    }
    assert stored_limits(contest)["min_long_edge"] is None


def test_a_cleared_maximum_compares_the_minimum_with_the_hard_limit(
    client, organizer, settings
):
    contest = upcoming(organizer, min_long_edge=3000, max_long_edge=3000)
    settings.ENTRIES_MAX_UPLOAD_RESOLUTION = 2000

    response = client.patch(detail(contest), {"max_long_edge": None}, format="json")

    assert response.status_code == 400
    assert response.json() == {
        "min_long_edge": [
            "The minimum long edge cannot be above the maximum long edge, 2,000 px."
        ]
    }


def test_a_lowered_hard_limit_leaves_the_other_values_editable(
    client, organizer, settings
):
    contest = upcoming(organizer, max_file_size=MAX_SIZE)
    settings.ENTRIES_MAX_UPLOAD_SIZE = 1000

    response = client.patch(detail(contest), {"title": "Changed"}, format="json")

    assert response.status_code == 200, response.data
    assert stored_limits(contest)["max_file_size"] == MAX_SIZE
