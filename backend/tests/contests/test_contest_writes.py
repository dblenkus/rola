"""Let organizers and superusers create and change contests through the API."""

import logging
from datetime import timedelta

import pytest
from django.utils import timezone
from rest_framework.test import APIClient

from rola.accounts.models import Email
from rola.contests import services
from rola.contests.models import Contest, Organizer, Theme
from tests.factories import create_user, organized_contest

pytestmark = pytest.mark.django_db

CONTESTS = "/api/v1/contests"

WRITABLE = {
    "title",
    "description",
    "start_date",
    "end_date",
    "publish_date",
    "notice_html",
    "confirmation_html",
    "date_of_birth_required",
    "club_visible",
    "club_required",
    "school_visible",
    "school_required",
}


def detail(contest):
    """Return the API path of the contest."""
    return f"{CONTESTS}/{contest.pk}"


def client_of(account):
    """Return an API client authenticated as the account, or anonymous for None."""
    client = APIClient()
    if account is not None:
        client.force_authenticate(account)
    return client


def new_contest(**changes):
    """Return a valid creation request for a contest that starts tomorrow."""
    now = timezone.now()
    return {
        "title": "New contest",
        "start_date": (now + timedelta(days=1)).isoformat(),
        "end_date": (now + timedelta(days=2)).isoformat(),
        "publish_date": (now + timedelta(days=3)).isoformat(),
        "themes": [{"title": "Nature", "max_photos": 4}],
        **changes,
    }


@pytest.fixture
def accounts(db):
    """Create an account of each role, with a contest organized by ``organizer``."""
    organizer = create_user("organizer", organizer=True)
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
    contest = organized_contest(organizer, accounts["revoked organizer"])
    return accounts | {"contest": contest}


def snapshot():
    """Return every stored contest, organizer link and theme, to compare later."""
    return (
        list(Contest.objects.values()),
        list(Organizer.objects.values()),
        list(Theme.objects.values()),
    )


@pytest.mark.parametrize(
    ("role", "status"),
    [
        ("anonymous", 401),
        ("entrant", 403),
        ("revoked organizer", 403),
        ("staff", 403),
        ("organizer", 201),
        ("superuser", 201),
    ],
)
def test_who_may_create_a_contest(accounts, role, status):
    before = snapshot()

    response = client_of(accounts[role]).post(CONTESTS, new_contest(), format="json")

    assert response.status_code == status, response.data
    if status != 201:
        assert snapshot() == before


def test_an_inactive_organizer_may_not_create_a_contest(accounts):
    organizer = accounts["organizer"]
    organizer.is_active = False
    organizer.save()

    response = client_of(organizer).post(CONTESTS, new_contest(), format="json")

    assert response.status_code == 403, response.data


@pytest.mark.parametrize(
    ("role", "status"),
    [
        ("anonymous", 401),
        ("entrant", 403),
        ("staff", 403),
        ("revoked organizer", 403),
        ("other organizer", 403),
        ("organizer", 200),
        ("superuser", 200),
    ],
)
def test_who_may_change_a_contest(accounts, role, status):
    contest = accounts["contest"]
    before = snapshot()

    response = client_of(accounts[role]).patch(
        detail(contest), {"title": "Changed"}, format="json"
    )

    assert response.status_code == status, response.data
    if status == 200:
        assert Contest.objects.get(pk=contest.pk).title == "Changed"
    else:
        assert snapshot() == before


@pytest.mark.parametrize("method", ["put", "delete"])
@pytest.mark.parametrize(
    ("role", "status"),
    [
        ("anonymous", 401),
        ("entrant", 403),
        ("other organizer", 405),
        ("organizer", 405),
        ("superuser", 405),
    ],
)
def test_contests_are_neither_replaced_nor_deleted(accounts, method, role, status):
    contest = accounts["contest"]
    before = snapshot()

    response = getattr(client_of(accounts[role]), method)(
        detail(contest), new_contest(), format="json"
    )

    assert response.status_code == status, response.data
    assert snapshot() == before


def test_changing_a_missing_contest_answers_404(accounts):
    missing = Contest.objects.order_by("pk").last().pk + 1

    response = client_of(accounts["organizer"]).patch(
        f"{CONTESTS}/{missing}", {"title": "Changed"}, format="json"
    )

    assert response.status_code == 404, response.data


def test_an_organizer_reaches_only_its_own_contests_as_managed(accounts):
    own = accounts["contest"]
    other = organized_contest(accounts["other organizer"], title="Other")
    client = client_of(accounts["organizer"])

    changed = client.patch(detail(other), {"title": "Taken"}, format="json")
    managed = client.get(detail(other), {"managed": "true"})
    public = client.get(detail(other))
    own_managed = client.get(detail(own), {"managed": "true"})

    assert changed.status_code == 403, changed.data
    assert Contest.objects.get(pk=other.pk).title == "Other"
    assert managed.status_code == 404, managed.data
    assert public.status_code == 200, public.data
    assert own_managed.status_code == 200, own_managed.data


@pytest.mark.parametrize(
    ("role", "expected"),
    [
        ("anonymous", []),
        ("entrant", []),
        ("revoked organizer", []),
        ("organizer", ["contest"]),
        ("other organizer", ["other"]),
        ("superuser", ["contest", "other", "unorganized"]),
    ],
)
def test_the_managed_filter_lists_the_contests_that_the_caller_manages(
    accounts, role, expected
):
    contests = {
        "contest": accounts["contest"],
        "other": organized_contest(accounts["other organizer"], title="Other"),
        "unorganized": organized_contest(title="Unorganized"),
    }

    response = client_of(accounts[role]).get(CONTESTS, {"managed": "true"})

    assert response.status_code == 200, response.data
    assert [item["id"] for item in response.data["results"]] == [
        contests[name].pk for name in expected
    ]


@pytest.mark.parametrize("value", ["false", "maybe"])
def test_other_values_of_the_managed_filter_list_every_contest(accounts, value):
    other = organized_contest(accounts["other organizer"], title="Other")

    response = client_of(accounts["organizer"]).get(CONTESTS, {"managed": value})

    assert response.status_code == 200, response.data
    assert [item["id"] for item in response.data["results"]] == [
        accounts["contest"].pk,
        other.pk,
    ]


def test_an_organizer_creates_and_organizes_the_contest(accounts, caplog):
    organizer = accounts["organizer"]
    caplog.set_level(logging.INFO, logger="rola.contests.services")

    response = client_of(organizer).post(
        CONTESTS,
        new_contest(description="About", club_visible=True, club_required=True),
        format="json",
    )

    assert response.status_code == 201, response.data
    contest = Contest.objects.get(pk=response.data["id"])
    assert contest.user == organizer
    assert list(contest.organizers.all()) == [organizer]
    assert (contest.title, contest.description) == ("New contest", "About")
    assert (contest.club_visible, contest.club_required) == (True, True)
    assert response.json() == client_of(None).get(detail(contest)).json()
    (theme,) = contest.themes.all()
    assert [record.getMessage() for record in caplog.records] == [
        f"Account {organizer.pk} created contest {contest.pk} with club_required, "
        "club_visible, description, end_date, publish_date, start_date, title, "
        f"and themes {theme.pk}."
    ]


@pytest.mark.parametrize("organizer", [False, True])
def test_a_superuser_creates_a_contest_without_becoming_its_organizer(db, organizer):
    admin = create_user("admin", superuser=True, organizer=organizer)

    response = client_of(admin).post(CONTESTS, new_contest(), format="json")

    assert response.status_code == 201, response.data
    contest = Contest.objects.get(pk=response.data["id"])
    assert contest.user == admin
    assert not contest.organizers.exists()


def test_fields_outside_the_contest_values_are_ignored(accounts):
    organizer = accounts["organizer"]
    other = accounts["other organizer"]
    email = Email.objects.create(subject="Thanks", html_body="<p>Thanks</p>")
    ignored = {
        "id": 999,
        "user": other.pk,
        "created": "2020-01-01T00:00:00Z",
        "modified": "2020-01-01T00:00:00Z",
        "header_image": "https://example.org/header.jpg",
        "login_required": True,
        "confirmation_email": email.pk,
        "organizers": [other.pk],
    }

    created = client_of(organizer).post(CONTESTS, new_contest(**ignored), format="json")
    assert created.status_code == 201, created.data
    contest = Contest.objects.get(pk=created.data["id"])
    changed = client_of(organizer).patch(
        detail(contest), {**ignored, "title": "Changed"}, format="json"
    )

    assert changed.status_code == 200, changed.data
    contest.refresh_from_db()
    assert contest.pk != 999
    assert contest.title == "Changed"
    assert contest.user == organizer
    assert list(contest.organizers.all()) == [organizer]
    assert list(contest.themes.values_list("title", flat=True)) == ["Nature"]
    assert not contest.header_image
    assert contest.login_required is False
    assert contest.confirmation_email is None
    assert contest.created.year != 2020


def test_a_contest_needs_its_publish_date(accounts):
    values = new_contest()
    del values["publish_date"]

    response = client_of(accounts["organizer"]).post(CONTESTS, values, format="json")

    assert response.status_code == 400
    assert response.json() == {"publish_date": ["This field is required."]}


@pytest.mark.parametrize("name", ["start_date", "end_date", "publish_date"])
def test_dates_without_an_offset_are_refused(accounts, name):
    naive = (timezone.now() + timedelta(days=5)).replace(tzinfo=None).isoformat()

    created = client_of(accounts["organizer"]).post(
        CONTESTS, new_contest(**{name: naive}), format="json"
    )
    changed = client_of(accounts["organizer"]).patch(
        detail(accounts["contest"]), {name: naive}, format="json"
    )

    message = {name: ["Include the offset from UTC, such as Z or +01:00."]}
    assert created.status_code == 400
    assert created.json() == message
    assert changed.status_code == 400
    assert changed.json() == message


def test_dates_keep_the_moment_that_their_offset_names(accounts):
    start = (timezone.now() + timedelta(days=1)).replace(microsecond=0)
    local = start.astimezone(timezone.get_fixed_timezone(120))

    response = client_of(accounts["organizer"]).post(
        CONTESTS, new_contest(start_date=local.isoformat()), format="json"
    )

    assert response.status_code == 201, response.data
    assert Contest.objects.get(pk=response.data["id"]).start_date == start
    assert response.json()["start_date"] == start.isoformat().replace("+00:00", "Z")


@pytest.mark.parametrize("kind", ["club", "school"])
def test_a_required_hidden_field_is_refused(accounts, kind):
    client = client_of(accounts["organizer"])
    upcoming = organized_contest(
        accounts["organizer"],
        start_date=timezone.now() + timedelta(days=1),
        end_date=timezone.now() + timedelta(days=2),
        publish_date=timezone.now() + timedelta(days=3),
        **{f"{kind}_visible": True, f"{kind}_required": True},
    )
    message = {f"{kind}_required": [f"A required {kind} must also be visible."]}

    created = client.post(
        CONTESTS, new_contest(**{f"{kind}_required": True}), format="json"
    )
    hidden = client.patch(detail(upcoming), {f"{kind}_visible": False}, format="json")

    assert created.status_code == 400
    assert created.json() == message
    assert hidden.status_code == 400
    assert hidden.json() == message
    upcoming.refresh_from_db()
    assert getattr(upcoming, f"{kind}_visible") is True


def test_the_texts_are_cleaned_when_they_are_written(accounts):
    client = client_of(accounts["organizer"])
    notice = '<p class="rl-button">Read <a href="https://example.org">this</a></p>'
    cleaned = (
        '<p>Read <a href="https://example.org" rel="noopener noreferrer">this</a></p>'
    )

    created = client.post(
        CONTESTS,
        new_contest(notice_html=notice, confirmation_html="<script>x()</script>Ok"),
        format="json",
    )
    assert created.status_code == 201, created.data
    contest = Contest.objects.get(pk=created.data["id"])
    changed = client.patch(
        detail(contest), {"confirmation_html": "<h1>Thanks</h1>"}, format="json"
    )

    assert created.data["notice_html"] == cleaned
    assert created.data["confirmation_html"] == "Ok"
    assert changed.status_code == 200, changed.data
    assert changed.data["confirmation_html"] == "Thanks"
    contest.refresh_from_db()
    assert (contest.notice_html, contest.confirmation_html) == (cleaned, "Thanks")


@pytest.mark.parametrize(
    ("name", "limit"),
    [("notice_html", 50_000), ("confirmation_html", 50_000), ("description", 5000)],
)
def test_long_texts_are_refused(accounts, name, limit):
    client = client_of(accounts["organizer"])

    longest = client.post(CONTESTS, new_contest(**{name: "a" * limit}), format="json")
    too_long = client.post(
        CONTESTS, new_contest(**{name: "a" * (limit + 1)}), format="json"
    )

    assert longest.status_code == 201, longest.data
    assert too_long.status_code == 400
    assert list(too_long.json()) == [name]


def test_a_change_logs_the_account_the_contest_and_the_fields(accounts, caplog):
    organizer = accounts["organizer"]
    contest = accounts["contest"]
    caplog.set_level(logging.INFO, logger="rola.contests.services")

    response = client_of(organizer).patch(
        detail(contest),
        {"title": "Changed", "description": "New", "notice_html": ""},
        format="json",
    )

    assert response.status_code == 200, response.data
    assert [record.getMessage() for record in caplog.records] == [
        f"Account {organizer.pk} changed contest {contest.pk}: fields description, "
        "title; themes added none, changed none, deleted none."
    ]


def test_a_change_without_a_difference_writes_nothing(accounts, caplog):
    contest = accounts["contest"]
    caplog.set_level(logging.INFO, logger="rola.contests.services")
    sent = {
        name: value
        for name, value in client_of(None).get(detail(contest)).json().items()
        if name in WRITABLE
    }

    response = client_of(accounts["organizer"]).patch(
        detail(contest), sent, format="json"
    )

    assert response.status_code == 200, response.data
    assert Contest.objects.get(pk=contest.pk).modified == contest.modified
    assert caplog.records == []


def test_a_change_reads_the_contest_again_and_writes_only_its_changes(accounts):
    stale = Contest.objects.get(pk=accounts["contest"].pk)
    Contest.objects.filter(pk=stale.pk).update(description="Changed elsewhere")

    changed = services.update_contest(
        accounts["organizer"], stale, {"title": "Changed"}
    )

    stored = Contest.objects.get(pk=stale.pk)
    assert (stored.title, stored.description) == ("Changed", "Changed elsewhere")
    assert (changed.title, changed.description) == ("Changed", "Changed elsewhere")
    assert stored.modified > stale.modified


def test_the_services_refuse_a_field_they_do_not_write(accounts):
    with pytest.raises(ValueError, match="login_required"):
        services.update_contest(
            accounts["organizer"], accounts["contest"], {"login_required": True}
        )


@pytest.mark.parametrize("path", [CONTESTS, "{detail}"])
def test_every_role_reads_the_same_fields(accounts, path):
    path = path.format(detail=detail(accounts["contest"]))
    bodies = {
        role: client_of(accounts[role]).get(path).json()
        for role in ("anonymous", "entrant", "organizer", "superuser")
    }

    keys = {
        role: sorted(body["results"][0] if path == CONTESTS else body)
        for role, body in bodies.items()
    }
    assert len({tuple(value) for value in keys.values()}) == 1
    assert set(keys["anonymous"]) > WRITABLE
    for hidden in ("login_required", "confirmation_email", "organizers", "user"):
        assert hidden not in keys["anonymous"]
