"""Write a contest's themes with the contest, as its whole list of themes."""

import logging
from datetime import timedelta

import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone
from rest_framework.test import APIClient

from rola.contests.models import Contest, Theme
from rola.entries.models import Author, Submission
from tests.factories import create_user, organized_contest

pytestmark = pytest.mark.django_db

CONTESTS = "/api/v1/contests"

#: The start, end and publish dates of each stage, in days from now.
STAGES = {
    "upcoming": (1, 2, 3),
    "open": (-1, 1, 2),
    "judging": (-2, -1, 1),
    "published": (-3, -2, -1),
}

THEME_FIELDS = ["id", "created", "modified", "title", "is_series", "max_photos"]

NO_THEMES = "A contest needs at least one theme."
NEW_ID = "A theme of a new contest cannot have an id."
UNKNOWN_ID = "The contest has no theme with this id."
REPEATED_ID = "This id appears more than once in the list."
NOT_ADDED = "Entries have closed, so the contest can get no new themes."
NOT_DELETED = "The contest has started, so its themes can no longer be deleted."
CLOSED = "Entries have closed, so the number of photographs can no longer change."
ONLY_RISE = "Entries are open, so the number of photographs can only rise."
SERIES = (
    "The contest has started, so whether the theme is a series can no longer change."
)
REQUIRED = "This field is required."


def detail(contest):
    """Return the API path of the contest."""
    return f"{CONTESTS}/{contest.pk}"


def client_of(account):
    """Return an API client authenticated as the account, or anonymous for None."""
    client = APIClient()
    if account is not None:
        client.force_authenticate(account)
    return client


def contest_in(stage, *organizers, **fields):
    """Create a contest of the organizers in the given stage."""
    start, end, publish = (
        timezone.now() + timedelta(days=count) for count in STAGES[stage]
    )
    return organized_contest(
        *organizers, start_date=start, end_date=end, publish_date=publish, **fields
    )


def theme_of(contest, **fields):
    """Create a theme of the contest."""
    values = {"title": "Nature", "max_photos": 4, "is_series": False, **fields}
    return Theme.objects.create(contest=contest, **values)


def item(theme, **changes):
    """Return the list item that keeps the theme, with the given changes."""
    return {
        "id": theme.pk,
        "title": theme.title,
        "is_series": theme.is_series,
        "max_photos": theme.max_photos,
        **changes,
    }


def new_contest(themes):
    """Return a valid creation request of an upcoming contest with the themes."""
    now = timezone.now()
    return {
        "title": "New contest",
        "start_date": (now + timedelta(days=1)).isoformat(),
        "end_date": (now + timedelta(days=2)).isoformat(),
        "publish_date": (now + timedelta(days=3)).isoformat(),
        "themes": themes,
    }


def themes():
    """Return every stored theme, to compare later."""
    return list(Theme.objects.order_by("pk").values())


def contests():
    """Return every stored contest, to compare later."""
    return list(Contest.objects.order_by("pk").values())


def submit_to(theme):
    """Store a submission of an entrant to the theme."""
    entrant = create_user(f"entrant-{theme.pk}")
    author = Author.objects.create(user=entrant, first_name="Entrant")
    Submission.objects.create(user=entrant, author=author, theme=theme, title="Photo")


@pytest.fixture
def organizer(db):
    """Create an organizer."""
    return create_user("organizer", organizer=True)


@pytest.fixture
def client(organizer):
    """Return an API client of the organizer."""
    return client_of(organizer)


def test_a_new_contest_is_created_with_its_themes(client, organizer):
    response = client.post(
        CONTESTS,
        new_contest(
            [
                {"title": "Nature", "max_photos": 4},
                {"title": "Portraits", "max_photos": 1, "is_series": True},
            ]
        ),
        format="json",
    )

    assert response.status_code == 201, response.data
    contest = Contest.objects.get(pk=response.data["id"])
    stored = list(contest.themes.order_by("pk"))
    assert [
        (theme.title, theme.max_photos, theme.is_series, theme.user) for theme in stored
    ] == [
        ("Nature", 4, False, organizer),
        ("Portraits", 1, True, organizer),
    ]
    body = response.json()["themes"]
    assert [list(theme) for theme in body] == [THEME_FIELDS, THEME_FIELDS]
    assert [theme["id"] for theme in body] == [theme.pk for theme in stored]
    assert response.json() == APIClient().get(detail(contest)).json()


@pytest.mark.parametrize(
    ("sent", "errors"),
    [
        ({}, {"themes": [REQUIRED]}),
        ({"themes": []}, {"themes": [NO_THEMES]}),
        ({"themes": None}, {"themes": ["This field may not be null."]}),
    ],
)
def test_a_new_contest_needs_at_least_one_theme(client, sent, errors):
    values = new_contest([])
    del values["themes"]

    response = client.post(CONTESTS, {**values, **sent}, format="json")

    assert response.status_code == 400
    assert response.json() == errors
    assert contests() == []
    assert themes() == []


def test_a_write_lists_at_most_fifty_themes(client):
    values = new_contest([])
    values["themes"] = [{"title": f"Theme {n}", "max_photos": 1} for n in range(51)]

    response = client.post(CONTESTS, values, format="json")

    assert response.status_code == 400
    assert response.json() == {
        "themes": {
            "non_field_errors": ["Ensure this field has no more than 50 elements."]
        }
    }
    assert contests() == []
    assert themes() == []


def test_the_themes_of_a_new_contest_name_no_id(client, organizer):
    other = theme_of(contest_in("upcoming", organizer, title="Other"))
    before = (contests(), themes())

    response = client.post(
        CONTESTS,
        new_contest([{"title": "Nature", "max_photos": 4}, item(other, title="Taken")]),
        format="json",
    )

    assert response.status_code == 400
    assert response.json() == {"themes": {"1": {"id": [NEW_ID]}}}
    assert (contests(), themes()) == before


def test_a_new_contest_reports_the_errors_of_its_fields_and_themes_together(
    client,
):
    values = new_contest([{"title": "Nature", "max_photos": 4, "id": 1}])
    values["end_date"] = (timezone.now() - timedelta(days=1)).isoformat()

    response = client.post(CONTESTS, values, format="json")

    assert response.status_code == 400
    assert response.json() == {
        "end_date": ["The end date must be in the future."],
        "themes": {"0": {"id": [NEW_ID]}},
    }
    assert contests() == []


@pytest.mark.parametrize(
    ("role", "status"),
    [
        ("anonymous", 401),
        ("entrant", 403),
        ("other organizer", 403),
        ("organizer", 200),
        ("superuser", 200),
    ],
)
def test_who_may_change_the_themes_of_a_contest(organizer, role, status):
    accounts = {
        "anonymous": None,
        "entrant": create_user("entrant"),
        "other organizer": create_user("other", organizer=True),
        "organizer": organizer,
        "superuser": create_user("admin", superuser=True),
    }
    organized_contest(accounts["other organizer"], title="Other")
    contest = contest_in("upcoming", organizer)
    theme = theme_of(contest)
    before = themes()

    response = client_of(accounts[role]).patch(
        detail(contest),
        {"themes": [item(theme, title="Changed"), {"title": "New", "max_photos": 2}]},
        format="json",
    )

    assert response.status_code == status, response.data
    if status == 200:
        assert [theme["title"] for theme in response.json()["themes"]] == [
            "Changed",
            "New",
        ]
    else:
        assert themes() == before


def test_a_change_without_themes_keeps_them(client, organizer):
    contest = contest_in("upcoming", organizer)
    theme_of(contest)
    theme_of(contest, title="City")
    before = themes()

    response = client.patch(detail(contest), {"title": "Changed"}, format="json")

    assert response.status_code == 200, response.data
    assert themes() == before
    assert [theme["title"] for theme in response.json()["themes"]] == [
        "Nature",
        "City",
    ]


def test_a_change_keeps_at_least_one_theme(client, organizer):
    contest = contest_in("upcoming", organizer)
    theme_of(contest)
    before = themes()

    response = client.patch(detail(contest), {"themes": []}, format="json")

    assert response.status_code == 400
    assert response.json() == {"themes": [NO_THEMES]}
    assert themes() == before


def test_a_change_writes_the_whole_list_of_themes(client, organizer):
    contest = contest_in("upcoming", organizer)
    kept = theme_of(contest, title="Kept")
    renamed = theme_of(contest, title="Old")
    deleted = theme_of(contest, title="Deleted")

    response = client.patch(
        detail(contest),
        {
            "themes": [
                {"title": "Added", "max_photos": 2},
                item(renamed, title="Renamed", max_photos=6, is_series=True),
                item(kept),
            ]
        },
        format="json",
    )

    assert response.status_code == 200, response.data
    added = Theme.objects.get(title="Added")
    assert not Theme.objects.filter(pk=deleted.pk).exists()
    assert Theme.objects.get(pk=kept.pk).modified == kept.modified
    stored = Theme.objects.get(pk=renamed.pk)
    assert (stored.title, stored.max_photos, stored.is_series) == ("Renamed", 6, True)
    # The response lists the themes in the order they were created.
    assert [(theme["id"], theme["title"]) for theme in response.json()["themes"]] == [
        (kept.pk, "Kept"),
        (renamed.pk, "Renamed"),
        (added.pk, "Added"),
    ]
    assert (added.max_photos, added.is_series) == (2, False)


@pytest.mark.parametrize(
    ("stage", "error"),
    [
        ("upcoming", None),
        ("open", None),
        ("judging", NOT_ADDED),
        ("published", NOT_ADDED),
    ],
)
def test_themes_are_added_until_entries_close(client, organizer, stage, error):
    contest = contest_in(stage, organizer)
    theme = theme_of(contest)

    response = client.patch(
        detail(contest),
        {"themes": [item(theme), {"title": "Portraits", "max_photos": 3}]},
        format="json",
    )

    if error is None:
        assert response.status_code == 200, response.data
        assert list(contest.themes.values_list("title", flat=True)) == [
            "Nature",
            "Portraits",
        ]
    else:
        assert response.status_code == 400
        assert response.json() == {"themes": [error]}
        assert list(contest.themes.all()) == [theme]


@pytest.mark.parametrize(
    ("stage", "error"),
    [
        ("upcoming", None),
        ("open", NOT_DELETED),
        ("judging", NOT_DELETED),
        ("published", NOT_DELETED),
    ],
)
def test_themes_are_deleted_until_the_contest_starts(client, organizer, stage, error):
    contest = contest_in(stage, organizer)
    kept = theme_of(contest)
    deleted = theme_of(contest, title="City")

    response = client.patch(detail(contest), {"themes": [item(kept)]}, format="json")

    if error is None:
        assert response.status_code == 200, response.data
        assert list(contest.themes.all()) == [kept]
    else:
        assert response.status_code == 400
        assert response.json() == {"themes": [error]}
        assert list(contest.themes.all()) == [kept, deleted]


def test_a_contest_that_has_closed_reports_both_list_errors(client, organizer):
    contest = contest_in("judging", organizer)
    theme_of(contest)

    response = client.patch(
        detail(contest),
        {"themes": [{"title": "Portraits", "max_photos": 3}]},
        format="json",
    )

    assert response.status_code == 400
    assert response.json() == {"themes": [NOT_ADDED, NOT_DELETED]}


@pytest.mark.parametrize("stage", STAGES)
def test_a_theme_is_renamed_in_every_stage(client, organizer, stage):
    contest = contest_in(stage, organizer)
    theme = theme_of(contest)

    response = client.patch(
        detail(contest), {"themes": [item(theme, title="Changed")]}, format="json"
    )

    assert response.status_code == 200, response.data
    assert response.json()["themes"][0]["title"] == "Changed"
    assert Theme.objects.get(pk=theme.pk).title == "Changed"


@pytest.mark.parametrize(
    ("stage", "change", "error"),
    [
        ("upcoming", {"is_series": True}, None),
        ("open", {"is_series": True}, ("is_series", SERIES)),
        ("judging", {"is_series": True}, ("is_series", SERIES)),
        ("published", {"is_series": True}, ("is_series", SERIES)),
        ("upcoming", {"max_photos": 6}, None),
        ("open", {"max_photos": 6}, None),
        ("judging", {"max_photos": 6}, ("max_photos", CLOSED)),
        ("published", {"max_photos": 6}, ("max_photos", CLOSED)),
        ("upcoming", {"max_photos": 2}, None),
        ("open", {"max_photos": 2}, ("max_photos", ONLY_RISE)),
        ("judging", {"max_photos": 2}, ("max_photos", CLOSED)),
        ("published", {"max_photos": 2}, ("max_photos", CLOSED)),
    ],
)
def test_the_stage_decides_how_a_theme_changes(client, organizer, stage, change, error):
    contest = contest_in(stage, organizer)
    first = theme_of(contest, title="First")
    theme = theme_of(contest)
    before = themes()

    response = client.patch(
        detail(contest),
        {"themes": [item(first), item(theme, **change)]},
        format="json",
    )

    if error is None:
        assert response.status_code == 200, response.data
        stored = Theme.objects.filter(pk=theme.pk).values(*change).get()
        assert stored == change
    else:
        name, message = error
        assert response.status_code == 400
        assert response.json() == {"themes": {"1": {name: [message]}}}
        assert themes() == before


@pytest.mark.parametrize("stage", STAGES)
def test_the_stored_themes_may_be_sent_back_in_every_stage(
    client, organizer, stage, caplog
):
    contest = contest_in(stage, organizer)
    theme_of(contest, is_series=True)
    theme_of(contest, title="City", max_photos=1)
    before = themes()
    caplog.set_level(logging.INFO, logger="rola.contests.services")
    sent = APIClient().get(detail(contest)).json()["themes"]

    response = client.patch(detail(contest), {"themes": sent}, format="json")

    assert response.status_code == 200, response.data
    assert themes() == before
    assert Contest.objects.get(pk=contest.pk).modified == contest.modified
    assert caplog.records == []


def test_an_id_names_a_stored_theme_of_the_contest_once(client, organizer):
    contest = contest_in("upcoming", organizer)
    theme = theme_of(contest)
    foreign = theme_of(contest_in("upcoming", organizer, title="Other"))
    missing = Theme.objects.order_by("pk").last().pk + 1
    before = themes()

    response = client.patch(
        detail(contest),
        {
            "themes": [
                item(theme),
                item(foreign),
                {**item(theme), "id": missing},
                item(theme, title="Again"),
                {"title": "New", "max_photos": 2},
            ]
        },
        format="json",
    )

    assert response.status_code == 400
    assert response.json() == {
        "themes": {
            "1": {"id": [UNKNOWN_ID]},
            "2": {"id": [UNKNOWN_ID]},
            "3": {"id": [REPEATED_ID]},
        }
    }
    assert themes() == before


def test_an_organizer_cannot_reach_the_themes_of_another_contest(organizer):
    other = create_user("other", organizer=True)
    own = contest_in("upcoming", organizer)
    theirs = contest_in("upcoming", other, title="Theirs")
    own_theme, their_theme = theme_of(own), theme_of(theirs)
    before = themes()
    client = client_of(organizer)

    changed = client.patch(
        detail(theirs), {"themes": [item(their_theme, title="Taken")]}, format="json"
    )
    moved = client.patch(
        detail(own),
        {"themes": [item(own_theme), item(their_theme, title="Taken")]},
        format="json",
    )

    assert changed.status_code == 403, changed.data
    assert moved.status_code == 400
    assert moved.json() == {"themes": {"1": {"id": [UNKNOWN_ID]}}}
    assert themes() == before


def test_one_refused_theme_refuses_the_whole_request(client, organizer):
    contest = contest_in("open", organizer, title="Salon")
    first = theme_of(contest, title="First")
    second = theme_of(contest)
    before = (contests(), themes())

    response = client.patch(
        detail(contest),
        {
            "title": "Changed",
            "end_date": (timezone.now() + timedelta(hours=30)).isoformat(),
            "themes": [
                item(first, title="Renamed", max_photos=9),
                item(second, max_photos=1),
                {"title": "Added", "max_photos": 2},
            ],
        },
        format="json",
    )

    assert response.status_code == 400
    assert response.json() == {"themes": {"1": {"max_photos": [ONLY_RISE]}}}
    assert (contests(), themes()) == before


def test_the_errors_of_the_fields_and_the_themes_come_together(client, organizer):
    contest = contest_in("open", organizer)
    theme = theme_of(contest)
    before = (contests(), themes())

    response = client.patch(
        detail(contest),
        {
            "start_date": timezone.now().isoformat(),
            "themes": [item(theme, is_series=True)],
        },
        format="json",
    )

    assert response.status_code == 400
    assert response.json() == {
        "start_date": [
            "The contest has started, so its start date can no longer change."
        ],
        "themes": {"0": {"is_series": [SERIES]}},
    }
    assert (contests(), themes()) == before


def test_a_theme_with_submissions_is_not_deleted(client, organizer):
    contest = contest_in("upcoming", organizer, title="Salon")
    kept = theme_of(contest, title="Kept")
    submitted = theme_of(contest, title="Submitted")
    submit_to(submitted)
    before = (contests(), themes())

    response = client.patch(
        detail(contest),
        {"title": "Changed", "themes": [item(kept, title="Renamed")]},
        format="json",
    )

    assert response.status_code == 400
    assert response.json() == {
        "themes": ['The theme "Submitted" has submissions, so it cannot be deleted.']
    }
    assert (contests(), themes()) == before


@pytest.mark.parametrize("creator", ["organizer", "superuser"])
def test_added_themes_belong_to_the_contests_creator(organizer, creator):
    admin = create_user("admin", superuser=True)
    contest = contest_in("upcoming", organizer)
    if creator == "superuser":
        contest.user = admin
        contest.save()
    co_organizer = create_user("co", organizer=True)
    contest.organizer_links.create(organizer=co_organizer)
    other = contest_in("upcoming", organizer, title="Other")

    response = client_of(co_organizer).patch(
        detail(contest),
        {
            "themes": [
                {
                    "title": "Portraits",
                    "max_photos": 3,
                    "user": co_organizer.pk,
                    "contest": other.pk,
                    "created": "2020-01-01T00:00:00Z",
                }
            ]
        },
        format="json",
    )

    assert response.status_code == 200, response.data
    theme = contest.themes.get()
    assert theme.user == {"organizer": organizer, "superuser": admin}[creator]
    assert theme.created.year != 2020
    assert not other.themes.exists()


@pytest.mark.parametrize(
    ("value", "valid"), [(0, False), (1, True), (100, True), (101, False)]
)
def test_a_theme_takes_from_1_to_100_photographs(client, organizer, value, valid):
    contest = contest_in("upcoming", organizer)
    theme = theme_of(contest)

    created = client.post(
        CONTESTS,
        new_contest([{"title": "Nature", "max_photos": value}]),
        format="json",
    )
    changed = client.patch(
        detail(contest),
        {"themes": [item(theme, max_photos=value)]},
        format="json",
    )

    if valid:
        assert created.status_code == 201, created.data
        assert changed.status_code == 200, changed.data
        assert Theme.objects.get(pk=theme.pk).max_photos == value
    else:
        assert created.status_code == 400
        assert changed.status_code == 400
        for response in (created, changed):
            assert list(response.json()) == ["themes"]
            assert list(response.json()["themes"]) == ["0"]
            assert list(response.json()["themes"]["0"]) == ["max_photos"]
        assert Theme.objects.get(pk=theme.pk).max_photos == 4


def test_every_theme_states_its_title_and_number_of_photographs(client, organizer):
    contest = contest_in("upcoming", organizer)
    theme = theme_of(contest)
    before = themes()

    response = client.patch(
        detail(contest),
        {"themes": [{"id": theme.pk, "title": "Changed"}, {"is_series": True}]},
        format="json",
    )

    assert response.status_code == 400
    assert response.json() == {
        "themes": {
            "0": {"max_photos": [REQUIRED]},
            "1": {"title": [REQUIRED], "max_photos": [REQUIRED]},
        }
    }
    assert themes() == before


def test_theme_writes_are_logged_with_the_contest(client, organizer, caplog):
    contest = contest_in("upcoming", organizer)
    kept = theme_of(contest, title="Kept")
    renamed = theme_of(contest, title="Old")
    deleted = theme_of(contest, title="Deleted")
    caplog.set_level(logging.INFO, logger="rola.contests.services")

    response = client.patch(
        detail(contest),
        {
            "title": "Changed",
            "themes": [
                item(kept),
                item(renamed, title="Renamed"),
                {"title": "Added", "max_photos": 2},
                {"title": "Also added", "max_photos": 2},
            ],
        },
        format="json",
    )

    assert response.status_code == 200, response.data
    first, second = Theme.objects.filter(title__endswith="dded").order_by("pk")
    assert [record.getMessage() for record in caplog.records] == [
        f"Account {organizer.pk} changed contest {contest.pk}: fields title; "
        f"themes added {first.pk}, {second.pk}, changed {renamed.pk}, "
        f"deleted {deleted.pk}."
    ]


@pytest.mark.skipif(
    connection.vendor != "postgresql", reason="Row locks need PostgreSQL."
)
def test_a_change_of_the_themes_locks_the_contest_row(client, organizer):
    contest = contest_in("upcoming", organizer)
    theme = theme_of(contest)

    with CaptureQueriesContext(connection) as queries:
        response = client.patch(
            detail(contest),
            {"themes": [item(theme, title="Changed")]},
            format="json",
        )

    assert response.status_code == 200, response.data
    locks = [
        query["sql"]
        for query in queries
        if 'FROM "contests_contest"' in query["sql"] and "FOR UPDATE" in query["sql"]
    ]
    assert len(locks) == 1
