"""Set up a contest in the Django admin."""

import pytest
from django.contrib.auth.models import Permission
from django.test import Client
from django.utils import timezone

from rola.contests.models import Contest
from tests.factories import CLUB_HOST, create_user, organized_contest

pytestmark = pytest.mark.django_db

CHANGELIST = "/django-admin/contests/contest/"


def split_datetime(prefix, value):
    """Return the admin's date and time inputs for a datetime field."""
    local = timezone.localtime(value)
    return {
        f"{prefix}_0": local.strftime("%Y-%m-%d"),
        f"{prefix}_1": local.strftime("%H:%M:%S"),
    }


def change_url(contest):
    """Return the admin's change form URL of the contest."""
    return f"/django-admin/contests/contest/{contest.pk}/change/"


def admin_browser(world):
    """Return a browser logged in to the admin as the world's superuser."""
    browser = Client()
    browser.force_login(world.admin)
    return browser


def change_form_data(world, **flags):
    """Return the contest change form's data with the given ticked flags."""
    contest = world.contest
    return {
        "title": contest.title,
        "description": "",
        **split_datetime("start_date", contest.start_date),
        **split_datetime("end_date", contest.end_date),
        **split_datetime("publish_date", contest.publish_date),
        **{flag: "on" for flag, ticked in flags.items() if ticked},
        "notice_html": "<p>Notice</p>",
        "confirmation_html": "<p>Thanks</p>",
        "organizer_links-TOTAL_FORMS": "0",
        "organizer_links-INITIAL_FORMS": "0",
        "organizer_links-MIN_NUM_FORMS": "0",
        "organizer_links-MAX_NUM_FORMS": "1000",
        "themes-TOTAL_FORMS": "1",
        "themes-INITIAL_FORMS": "1",
        "themes-MIN_NUM_FORMS": "0",
        "themes-MAX_NUM_FORMS": "1000",
        "themes-0-id": str(world.theme.pk),
        "themes-0-contest": str(contest.pk),
        "themes-0-title": world.theme.title,
        "themes-0-max_photos": str(world.theme.max_photos),
    }


def test_contest_change_form_sets_the_club_and_school_visibility(world):
    contest = world.contest
    browser = admin_browser(world)
    url = change_url(contest)

    form = browser.get(url).context["adminform"].form
    assert {"club_visible", "school_visible"} <= set(form.fields)

    data = change_form_data(
        world, club_visible=True, club_required=True, school_visible=True
    )
    response = browser.post(url, data)

    assert response.status_code == 302
    contest.refresh_from_db()
    assert contest.club_visible is True
    assert contest.club_required is True
    assert contest.school_visible is True
    assert contest.school_required is False


@pytest.mark.parametrize(
    ("field", "message"),
    [
        (
            "club",
            'A required club must be visible: tick "Club visible" or untick '
            '"Club required".',
        ),
        (
            "school",
            'A required school must be visible: tick "School visible" or '
            'untick "School required".',
        ),
    ],
)
def test_contest_change_form_refuses_a_required_field_that_is_hidden(
    world, field, message
):
    contest = world.contest
    browser = admin_browser(world)
    before = contest.modified

    response = browser.post(
        change_url(contest), change_form_data(world, **{f"{field}_required": True})
    )

    assert response.status_code == 200
    assert response.context["adminform"].form.non_field_errors() == [message]
    assert message in response.content.decode().replace("&quot;", '"')
    contest.refresh_from_db()
    assert contest.modified == before
    assert getattr(contest, f"{field}_required") is False


@pytest.mark.parametrize("field", ["club", "school"])
@pytest.mark.parametrize(
    ("visible", "required"), [(True, True), (True, False), (False, False)]
)
def test_contest_change_form_saves_a_visible_or_optional_field(
    world, field, visible, required
):
    contest = world.contest
    flags = {f"{field}_visible": visible, f"{field}_required": required}

    response = admin_browser(world).post(
        change_url(contest), change_form_data(world, **flags)
    )

    assert response.status_code == 302
    contest.refresh_from_db()
    assert getattr(contest, f"{field}_visible") is visible
    assert getattr(contest, f"{field}_required") is required


def test_contest_change_form_sets_the_photograph_limits(world):
    contest = world.contest
    browser = admin_browser(world)
    url = change_url(contest)
    limits = ("max_file_size", "min_long_edge", "max_long_edge", "min_short_edge")
    assert set(limits) <= set(browser.get(url).context["adminform"].form.fields)

    response = browser.post(url, {**change_form_data(world), "min_long_edge": "2500"})

    assert response.status_code == 302
    stored = Contest.objects.values(*limits).get(pk=contest.pk)
    assert stored == {**dict.fromkeys(limits), "min_long_edge": 2500}


def test_contest_change_form_refuses_a_limit_above_the_hard_limit(world):
    contest = world.contest
    before = contest.modified

    response = admin_browser(world).post(
        change_url(contest), {**change_form_data(world), "max_long_edge": "3501"}
    )

    assert response.status_code == 200
    assert response.context["adminform"].form.errors == {
        "max_long_edge": ["The maximum long edge can be at most 3,500 px."]
    }
    contest.refresh_from_db()
    assert contest.modified == before


def test_contest_change_form_saves_an_empty_notice_and_confirmation(world):
    contest = world.contest
    data = {**change_form_data(world), "notice_html": "", "confirmation_html": ""}

    response = admin_browser(world).post(change_url(contest), data)

    assert response.status_code == 302
    contest.refresh_from_db()
    assert contest.notice_html == ""
    assert contest.confirmation_html == ""


def test_contest_change_form_sanitizes_the_notice_and_confirmation(world):
    contest = world.contest
    data = {
        **change_form_data(world),
        "notice_html": '<p class="lead" onclick="steal()">Notice</p><script>x()</script>',
        "confirmation_html": '<a href="/django-admin/">Thanks</a><!-- note -->',
    }

    response = admin_browser(world).post(change_url(contest), data)

    assert response.status_code == 302
    contest.refresh_from_db()
    assert contest.notice_html == "<p>Notice</p>"
    assert contest.confirmation_html == '<a rel="noopener noreferrer">Thanks</a>'


def test_contest_add_form_sanitizes_the_notice(world):
    data = {
        "title": "New contest",
        "description": "",
        **split_datetime("start_date", world.contest.start_date),
        **split_datetime("end_date", world.contest.end_date),
        **split_datetime("publish_date", world.contest.publish_date),
        "notice_html": "<h1>Notice</h1><iframe></iframe>",
        "organizer_links-TOTAL_FORMS": "0",
        "organizer_links-INITIAL_FORMS": "0",
        "organizer_links-MIN_NUM_FORMS": "0",
        "organizer_links-MAX_NUM_FORMS": "1000",
        "themes-TOTAL_FORMS": "0",
        "themes-INITIAL_FORMS": "0",
        "themes-MIN_NUM_FORMS": "0",
        "themes-MAX_NUM_FORMS": "1000",
    }

    response = admin_browser(world).post("/django-admin/contests/contest/add/", data)

    assert response.status_code == 302
    contest = Contest.objects.get(title="New contest")
    assert contest.notice_html == "Notice"


def test_the_site_filter_offers_only_the_sites_of_the_listed_contests(club_site):
    organizer = create_user("organizer", organizer=True)
    organizer.is_staff = True
    organizer.save()
    organizer.user_permissions.add(
        *Permission.objects.filter(content_type__app_label="contests")
    )
    organized_contest(organizer, title="Main")
    organized_contest(title="Club", site=club_site)
    staff = Client()
    staff.force_login(organizer)
    superuser = Client()
    superuser.force_login(create_user("admin", superuser=True))

    assert CLUB_HOST not in staff.get(CHANGELIST).text
    assert CLUB_HOST in superuser.get(CHANGELIST).text
