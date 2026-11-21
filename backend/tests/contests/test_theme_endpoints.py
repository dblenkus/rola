"""Let the managers of a contest add, change and delete its themes through the API."""

import logging
from datetime import timedelta

import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone
from rest_framework.test import APIClient

from rola.contests.models import Theme
from rola.entries.models import Author, Submission
from tests.factories import create_user, organized_contest

pytestmark = pytest.mark.django_db

THEMES = "/api/v1/themes"

#: The start, end and publish dates of each stage, in days from now.
STAGES = {
    "upcoming": (1, 2, 3),
    "open": (-1, 1, 2),
    "judging": (-2, -1, 1),
    "published": (-3, -2, -1),
}

THEME_KEYS = {
    "id",
    "created",
    "modified",
    "contest",
    "title",
    "is_series",
    "max_photos",
}

CLOSED = "Entries have closed, so the number of photographs can no longer change."
ONLY_RISE = "Entries are open, so the number of photographs can only rise."
SERIES = (
    "The contest has started, so whether the theme is a series can no longer change."
)


def detail(theme):
    """Return the API path of the theme."""
    return f"{THEMES}/{theme.pk}"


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


def new_theme(contest, **changes):
    """Return a valid request that adds a theme to the contest."""
    return {"contest": contest.pk, "title": "Portraits", "max_photos": 3, **changes}


def stored(theme):
    """Return the theme's stored values."""
    return Theme.objects.filter(pk=theme.pk).values().get()


def themes():
    """Return every stored theme, to compare later."""
    return list(Theme.objects.order_by("pk").values())


@pytest.fixture
def organizer(db):
    """Create an organizer."""
    return create_user("organizer", organizer=True)


@pytest.fixture
def client(organizer):
    """Return an API client of the organizer."""
    return client_of(organizer)


@pytest.fixture
def accounts(organizer):
    """Create an account of each role, with an upcoming contest of ``organizer``."""
    accounts = {
        "anonymous": None,
        "entrant": create_user("entrant"),
        "organizer": organizer,
        "other organizer": create_user("other", organizer=True),
        "revoked organizer": create_user("revoked"),
        "staff": create_user("staff"),
        "superuser": create_user("admin", superuser=True),
    }
    accounts["staff"].is_staff = True
    accounts["staff"].save()
    organized_contest(accounts["other organizer"], title="Other")
    contest = contest_in("upcoming", organizer, accounts["revoked organizer"])
    return accounts | {"contest": contest, "theme": theme_of(contest)}


ROLES = [
    ("anonymous", 401),
    ("entrant", 403),
    ("staff", 403),
    ("revoked organizer", 403),
    ("other organizer", 403),
]


@pytest.mark.parametrize(
    ("role", "status"), [*ROLES, ("organizer", 201), ("superuser", 201)]
)
def test_who_may_add_a_theme(accounts, role, status):
    before = themes()

    response = client_of(accounts[role]).post(
        THEMES, new_theme(accounts["contest"]), format="json"
    )

    assert response.status_code == status, response.data
    if status == 201:
        theme = Theme.objects.get(pk=response.data["id"])
        assert theme.contest == accounts["contest"]
        assert (theme.title, theme.max_photos, theme.is_series) == (
            "Portraits",
            3,
            False,
        )
    else:
        assert themes() == before


@pytest.mark.parametrize(
    ("role", "status"), [*ROLES, ("organizer", 200), ("superuser", 200)]
)
def test_who_may_change_a_theme(accounts, role, status):
    theme = accounts["theme"]
    before = themes()

    response = client_of(accounts[role]).patch(
        detail(theme), {"title": "Changed"}, format="json"
    )

    assert response.status_code == status, response.data
    if status == 200:
        assert stored(theme)["title"] == "Changed"
    else:
        assert themes() == before


@pytest.mark.parametrize(
    ("role", "status"), [*ROLES, ("organizer", 204), ("superuser", 204)]
)
def test_who_may_delete_a_theme(accounts, role, status):
    theme = accounts["theme"]
    before = themes()

    response = client_of(accounts[role]).delete(detail(theme))

    assert response.status_code == status, response.data
    if status == 204:
        assert not Theme.objects.filter(pk=theme.pk).exists()
    else:
        assert themes() == before


def test_an_organizer_reaches_only_the_themes_of_its_own_contests(accounts):
    other = theme_of(contest_in("upcoming", accounts["other organizer"]))
    client = client_of(accounts["organizer"])
    before = themes()

    added = client.post(THEMES, new_theme(other.contest), format="json")
    changed = client.patch(detail(other), {"title": "Taken"}, format="json")
    deleted = client.delete(detail(other))

    assert (added.status_code, changed.status_code, deleted.status_code) == (
        403,
        403,
        403,
    )
    assert themes() == before


@pytest.mark.parametrize("role", ["anonymous", "entrant", "organizer"])
def test_anyone_reads_a_theme(accounts, role):
    theme = accounts["theme"]

    response = client_of(accounts[role]).get(detail(theme))

    assert response.status_code == 200, response.data
    assert set(response.json()) == THEME_KEYS
    assert response.json()["contest"] == theme.contest_id
    assert response.json()["title"] == "Nature"


@pytest.mark.parametrize("role", ["anonymous", "organizer", "superuser"])
def test_themes_are_not_listed(accounts, role):
    response = client_of(accounts[role]).get(THEMES)

    assert response.status_code == 405, response.data


@pytest.mark.parametrize(
    ("role", "status"),
    [("anonymous", 401), ("entrant", 403), ("organizer", 405), ("superuser", 405)],
)
def test_themes_are_not_replaced(accounts, role, status):
    theme = accounts["theme"]
    before = themes()

    response = client_of(accounts[role]).put(
        detail(theme), new_theme(accounts["contest"]), format="json"
    )

    assert response.status_code == status, response.data
    assert themes() == before


def test_a_missing_theme_answers_404(accounts):
    missing = Theme.objects.order_by("pk").last().pk + 1
    client = client_of(accounts["organizer"])

    changed = client.patch(f"{THEMES}/{missing}", {"title": "Changed"}, format="json")
    deleted = client.delete(f"{THEMES}/{missing}")

    assert (changed.status_code, deleted.status_code) == (404, 404)


@pytest.mark.parametrize(
    ("stage", "status"),
    [("upcoming", 201), ("open", 201), ("judging", 403), ("published", 403)],
)
def test_themes_are_added_until_entries_close(client, organizer, stage, status):
    contest = contest_in(stage, organizer)

    response = client.post(THEMES, new_theme(contest), format="json")

    assert response.status_code == status, response.data
    if status == 403:
        assert response.json() == {
            "detail": "Entries have closed, so the contest can get no new themes."
        }
        assert not contest.themes.exists()
    else:
        assert contest.themes.get().title == "Portraits"


@pytest.mark.parametrize("stage", STAGES)
def test_the_title_changes_in_every_stage(client, organizer, stage):
    theme = theme_of(contest_in(stage, organizer))

    response = client.patch(detail(theme), {"title": "Changed"}, format="json")

    assert response.status_code == 200, response.data
    assert response.json()["title"] == "Changed"
    assert stored(theme)["title"] == "Changed"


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
    theme = theme_of(contest_in(stage, organizer))
    before = stored(theme)

    response = client.patch(detail(theme), change, format="json")

    if error is None:
        assert response.status_code == 200, response.data
        assert {name: stored(theme)[name] for name in change} == change
    else:
        name, message = error
        assert response.status_code == 400
        assert response.json() == {name: [message]}
        assert stored(theme) == before


@pytest.mark.parametrize("stage", STAGES)
def test_stored_values_may_be_sent_back_in_every_stage(client, organizer, stage):
    theme = theme_of(contest_in(stage, organizer), is_series=True)
    body = APIClient().get(detail(theme)).json()

    response = client.patch(
        detail(theme),
        {
            "contest": body["contest"],
            "is_series": body["is_series"],
            "max_photos": body["max_photos"],
            "title": "Changed",
        },
        format="json",
    )

    assert response.status_code == 200, response.data
    assert stored(theme)["title"] == "Changed"


@pytest.mark.parametrize(
    ("stage", "status"),
    [("upcoming", 204), ("open", 403), ("judging", 403), ("published", 403)],
)
def test_themes_are_deleted_until_the_contest_starts(client, organizer, stage, status):
    theme = theme_of(contest_in(stage, organizer))

    response = client.delete(detail(theme))

    assert response.status_code == status, response.data
    if status == 403:
        assert response.json() == {
            "detail": "The contest has started, so its themes can no longer be deleted."
        }
        assert Theme.objects.filter(pk=theme.pk).exists()
    else:
        assert not Theme.objects.filter(pk=theme.pk).exists()


def test_a_theme_with_submissions_is_not_deleted(client, organizer):
    theme = theme_of(contest_in("upcoming", organizer))
    entrant = create_user("entrant")
    author = Author.objects.create(user=entrant, first_name="Entrant")
    Submission.objects.create(user=entrant, author=author, theme=theme, title="Photo")

    response = client.delete(detail(theme))

    assert response.status_code == 403
    assert response.json() == {
        "detail": "The theme has submissions, so it cannot be deleted."
    }
    assert Theme.objects.filter(pk=theme.pk).exists()


def test_a_theme_stays_in_its_contest(client, organizer):
    theme = theme_of(contest_in("upcoming", organizer))
    other = contest_in("upcoming", organizer, title="Other")

    moved = client.patch(detail(theme), {"contest": other.pk}, format="json")
    kept = client.patch(
        detail(theme), {"contest": theme.contest_id, "title": "Kept"}, format="json"
    )

    assert moved.status_code == 400
    assert moved.json() == {"contest": ["A theme cannot move to another contest."]}
    assert kept.status_code == 200, kept.data
    assert stored(theme)["contest_id"] == theme.contest_id
    assert stored(theme)["title"] == "Kept"


@pytest.mark.parametrize(
    ("value", "status"), [(0, 400), (1, 201), (100, 201), (101, 400)]
)
def test_a_theme_takes_from_1_to_100_photographs(client, organizer, value, status):
    contest = contest_in("upcoming", organizer)
    theme = theme_of(contest)

    created = client.post(THEMES, new_theme(contest, max_photos=value), format="json")
    changed = client.patch(detail(theme), {"max_photos": value}, format="json")

    assert created.status_code == status, created.data
    assert changed.status_code == (200 if status == 201 else 400), changed.data
    if status == 400:
        assert set(created.json()) == {"max_photos"}
        assert set(changed.json()) == {"max_photos"}
        assert stored(theme)["max_photos"] == 4
    else:
        assert stored(theme)["max_photos"] == value


@pytest.mark.parametrize("creator", ["organizer", "superuser"])
def test_a_theme_belongs_to_the_contests_creator(accounts, creator):
    contest = accounts["contest"]
    co_organizer = create_user("co", organizer=True)
    contest.organizer_links.create(organizer=co_organizer)
    if creator == "superuser":
        contest.user = accounts["superuser"]
        contest.save()
    other = accounts["other organizer"]

    response = client_of(co_organizer).post(
        THEMES,
        new_theme(contest, id=999, user=other.pk, created="2020-01-01T00:00:00Z"),
        format="json",
    )

    assert response.status_code == 201, response.data
    theme = Theme.objects.get(pk=response.data["id"])
    assert theme.pk != 999
    assert theme.user == accounts[creator]
    assert theme.created.year != 2020


def test_theme_writes_are_logged(client, organizer, caplog):
    contest = contest_in("upcoming", organizer)
    caplog.set_level(logging.INFO, logger="rola.contests.services")

    created = client.post(THEMES, new_theme(contest), format="json")
    theme_id = created.data["id"]
    client.patch(f"{THEMES}/{theme_id}", {"title": "Changed"}, format="json")
    client.delete(f"{THEMES}/{theme_id}")

    assert [record.getMessage() for record in caplog.records] == [
        f"Account {organizer.pk} added theme {theme_id} with max_photos, title "
        f"to contest {contest.pk}.",
        f"Account {organizer.pk} changed title of theme {theme_id} of contest "
        f"{contest.pk}.",
        f"Account {organizer.pk} deleted theme {theme_id} of contest {contest.pk}.",
    ]


@pytest.mark.skipif(
    connection.vendor != "postgresql", reason="Row locks need PostgreSQL."
)
@pytest.mark.parametrize("method", ["post", "patch", "delete"])
def test_a_theme_write_locks_the_contest_row(client, organizer, method):
    contest = contest_in("upcoming", organizer)
    theme = theme_of(contest)
    path = THEMES if method == "post" else detail(theme)

    with CaptureQueriesContext(connection) as queries:
        response = getattr(client, method)(
            path, new_theme(contest, title="Changed"), format="json"
        )

    assert response.status_code in (200, 201, 204), response.data
    locks = [
        query["sql"]
        for query in queries
        if 'FROM "contests_contest"' in query["sql"] and "FOR UPDATE" in query["sql"]
    ]
    assert len(locks) == 1
