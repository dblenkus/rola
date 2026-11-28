"""Assign organizers to contests and scope what staff see in the contest admin."""

import json
from datetime import timedelta

import pytest
from django.contrib.auth.models import AnonymousUser, Permission
from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction
from django.db.models import ProtectedError
from django.test import Client
from django.utils import timezone

from rola.accounts.models import Email
from rola.contests.models import Contest, Organizer, Theme
from rola.judging.models import Judge
from tests.factories import create_user, organized_contest

pytestmark = pytest.mark.django_db

CHANGELIST = "/django-admin/contests/contest/"


def change_url(contest):
    """Return the admin's change form URL of the contest."""
    return f"{CHANGELIST}{contest.pk}/change/"


def browser_of(account):
    """Return a browser logged in to the admin as the account."""
    browser = Client()
    browser.force_login(account)
    return browser


def staff(name, *, organizer=True):
    """Return a staff account with every contest and theme permission."""
    account = create_user(name, organizer=organizer)
    account.is_staff = True
    account.save()
    account.user_permissions.add(
        *Permission.objects.filter(
            content_type__app_label="contests",
            content_type__model__in=["contest", "theme"],
        )
    )
    return account


def management_form(prefix, total=0, initial=0):
    """Return the management form data of an inline formset."""
    return {
        f"{prefix}-TOTAL_FORMS": str(total),
        f"{prefix}-INITIAL_FORMS": str(initial),
        f"{prefix}-MIN_NUM_FORMS": "0",
        f"{prefix}-MAX_NUM_FORMS": "1000",
    }


def split_datetime(prefix, value):
    """Return the admin's date and time inputs for a datetime field."""
    local = timezone.localtime(value)
    return {
        f"{prefix}_0": local.strftime("%Y-%m-%d"),
        f"{prefix}_1": local.strftime("%H:%M:%S"),
    }


def superuser_form_data(contest, *organizers):
    """Return the superuser's change form data that adds the given organizers."""
    data = {
        "title": contest.title,
        "description": "",
        **split_datetime("start_date", contest.start_date),
        **split_datetime("end_date", contest.end_date),
        **split_datetime("publish_date", contest.publish_date),
        "notice_html": "",
        "confirmation_html": "",
        "confirmation_email": "",
        **management_form("organizer_links", total=len(organizers)),
        **management_form("themes"),
    }
    for index, organizer in enumerate(organizers):
        data[f"organizer_links-{index}-contest"] = str(contest.pk)
        data[f"organizer_links-{index}-organizer"] = str(organizer.pk)
    return data


def test_an_account_organizes_a_contest_at_most_once():
    organizer = create_user("organizer", organizer=True)
    contest = organized_contest(organizer)

    with pytest.raises(IntegrityError), transaction.atomic():
        Organizer.objects.create(contest=contest, organizer=organizer)

    assert list(contest.organizers.all()) == [organizer]


def test_validation_refuses_a_new_link_to_an_unmarked_account():
    contest = organized_contest(creator=create_user("creator"))
    entrant = create_user("entrant")

    with pytest.raises(ValidationError) as error:
        Organizer(contest=contest, organizer=entrant).full_clean()

    assert error.value.message_dict == {
        "organizer": ["Only an account marked as an organizer can organize a contest."]
    }


def test_validation_accepts_a_new_link_to_a_marked_account():
    contest = organized_contest(creator=create_user("creator"))
    organizer = create_user("organizer", organizer=True)

    Organizer(contest=contest, organizer=organizer).full_clean()


def test_validation_keeps_an_existing_link_after_the_mark_is_removed():
    organizer = create_user("organizer", organizer=True)
    contest = organized_contest(organizer)
    organizer.is_organizer = False
    organizer.save()

    Organizer.objects.get(contest=contest).full_clean()


def test_validation_refuses_repointing_a_link_to_an_unmarked_account():
    contest = organized_contest(create_user("organizer", organizer=True))
    link = Organizer.objects.get(contest=contest)
    link.organizer = create_user("entrant")

    with pytest.raises(ValidationError) as error:
        link.full_clean()

    assert error.value.message_dict == {
        "organizer": ["Only an account marked as an organizer can organize a contest."]
    }


def test_validation_of_a_link_without_an_account_names_the_missing_field():
    contest = organized_contest(creator=create_user("creator"))

    with pytest.raises(ValidationError) as error:
        Organizer(contest=contest).full_clean()

    assert list(error.value.message_dict) == ["organizer"]
    assert error.value.message_dict["organizer"] == ["This field cannot be null."]


def test_an_account_that_organizes_a_contest_cannot_be_deleted():
    organizer = create_user("organizer", organizer=True)
    contest = organized_contest(organizer, creator=create_user("creator"))

    with pytest.raises(ProtectedError):
        organizer.delete()

    assert list(contest.organizers.all()) == [organizer]


def test_deleting_a_contest_deletes_its_organizer_links():
    contest = organized_contest(create_user("organizer", organizer=True))

    contest.delete()

    assert not Organizer.objects.exists()


def inactive_organizer():
    account = create_user("inactive", organizer=True)
    account.is_active = False
    account.save()
    return account


def revoked_organizer():
    return create_user("revoked", organizer=False)


@pytest.mark.parametrize(
    "account",
    [
        lambda: AnonymousUser(),
        inactive_organizer,
        lambda: create_user("entrant"),
        revoked_organizer,
    ],
    ids=["anonymous", "inactive organizer", "entrant", "revoked organizer"],
)
def test_managed_by_is_empty_for_an_account_that_manages_nothing(account):
    account = account()
    # The links exist, so only the account's state hides the contests.
    linked = [] if isinstance(account, AnonymousUser) else [account]
    contest = organized_contest(*linked, creator=create_user("creator"))

    assert list(Contest.objects.managed_by(account)) == []
    assert contest.is_managed_by(account) is False


def test_managed_by_returns_the_contests_an_organizer_organizes():
    organizer = create_user("organizer", organizer=True)
    other = create_user("other", organizer=True)
    first = organized_contest(organizer)
    shared = organized_contest(other, organizer)
    others = organized_contest(other)
    # The creator of a contest does not manage it without a link.
    created = organized_contest(creator=organizer)

    assert list(Contest.objects.managed_by(organizer)) == [first, shared]
    assert [first.is_managed_by(organizer), others.is_managed_by(organizer)] == [
        True,
        False,
    ]
    assert created.is_managed_by(organizer) is False


def test_managed_by_returns_every_contest_for_a_superuser():
    admin = create_user("admin", superuser=True)
    contests = [
        organized_contest(create_user("organizer", organizer=True)),
        organized_contest(creator=create_user("creator")),
    ]

    assert list(Contest.objects.managed_by(admin)) == contests
    assert all(contest.is_managed_by(admin) for contest in contests)


def test_has_started_and_has_closed_follow_the_entry_window():
    now = timezone.now()
    contest = Contest(
        start_date=now,
        end_date=now + timedelta(days=1),
        publish_date=now + timedelta(days=2),
    )
    second = timedelta(seconds=1)

    assert contest.has_started(now - second) is False
    assert contest.has_started(now) is True
    assert contest.has_closed(contest.end_date) is False
    assert contest.has_closed(contest.end_date + second) is True
    # Results published before the end date close the entries at publishing.
    contest.publish_date = now + timedelta(hours=1)
    assert contest.has_closed(contest.publish_date - second) is False
    assert contest.has_closed(contest.publish_date) is True


def test_has_started_and_has_closed_default_to_the_current_time():
    now = timezone.now()
    hour = timedelta(hours=1)
    upcoming = Contest(
        start_date=now + hour, end_date=now + 2 * hour, publish_date=now + 3 * hour
    )
    closed = Contest(
        start_date=now - 3 * hour, end_date=now - 2 * hour, publish_date=now + hour
    )

    assert (upcoming.has_started(), upcoming.has_closed()) == (False, False)
    assert (closed.has_started(), closed.has_closed()) == (True, True)


def test_staff_see_only_the_contests_they_manage_in_the_changelist():
    organizer = staff("organizer")
    managed = organized_contest(organizer, title="Managed")
    organized_contest(create_user("other", organizer=True), title="Other")
    organized_contest(creator=organizer, title="Created")

    response = browser_of(organizer).get(CHANGELIST)

    assert response.status_code == 200
    assert list(response.context["cl"].result_list) == [managed]


def test_staff_without_the_organizer_mark_see_no_contests():
    account = staff("legacy", organizer=False)
    organized_contest(account)

    response = browser_of(account).get(CHANGELIST)

    assert response.status_code == 200
    assert list(response.context["cl"].result_list) == []


def test_staff_cannot_open_a_contest_they_do_not_manage():
    organizer = staff("organizer")
    other = organized_contest(create_user("other", organizer=True))

    response = browser_of(organizer).get(change_url(other))

    assert response.status_code == 302
    assert response.headers["Location"] == "/django-admin/"


def test_staff_cannot_add_or_delete_contests():
    organizer = staff("organizer")
    contest = organized_contest(organizer)
    browser = browser_of(organizer)

    assert browser.get(f"{CHANGELIST}add/").status_code == 403
    assert browser.get(f"{CHANGELIST}{contest.pk}/delete/").status_code == 403
    assert (
        browser.post(f"{CHANGELIST}{contest.pk}/delete/", {"post": "yes"}).status_code
        == 403
    )
    changelist = browser.get(CHANGELIST)
    assert changelist.context["action_form"] is None
    browser.post(
        CHANGELIST,
        {"action": "delete_selected", "_selected_action": [contest.pk], "post": "yes"},
    )
    assert Contest.objects.filter(pk=contest.pk).exists()


def test_staff_change_only_the_header_image_and_the_confirmation_email():
    organizer = staff("organizer")
    contest = organized_contest(organizer, title="Original")
    theme = Theme.objects.create(contest=contest, title="Nature", max_photos=4)
    email = Email.objects.create(subject="Thanks", body="Thanks")
    browser = browser_of(organizer)

    response = browser.get(change_url(contest))

    assert response.status_code == 200
    form = response.context["adminform"].form
    assert set(form.fields) == {"header_image", "confirmation_email"}
    assert "Download" in response.text
    (themes,) = response.context["inline_admin_formsets"]
    assert themes.formset.prefix == "themes"
    assert (
        themes.has_add_permission,
        themes.has_change_permission,
        themes.has_delete_permission,
    ) == (False, False, False)

    data = {
        "title": "Changed",
        "notice_html": "<p>Changed</p>",
        "confirmation_email": str(email.pk),
        **management_form("themes", total=1, initial=1),
        "themes-0-id": str(theme.pk),
        "themes-0-contest": str(contest.pk),
        "themes-0-title": "Changed",
        "themes-0-max_photos": "9",
        **management_form("organizer_links", total=1),
        "organizer_links-0-contest": str(contest.pk),
        "organizer_links-0-organizer": str(create_user("added", organizer=True).pk),
    }
    response = browser.post(change_url(contest), data)

    assert response.status_code == 302
    contest.refresh_from_db()
    theme.refresh_from_db()
    assert contest.title == "Original"
    assert contest.notice_html == ""
    assert contest.confirmation_email == email
    assert (theme.title, theme.max_photos) == ("Nature", 4)
    assert list(contest.organizers.all()) == [organizer]


def test_superusers_see_the_organizers_before_the_themes():
    admin = create_user("admin", superuser=True)
    contest = organized_contest(create_user("organizer", organizer=True))

    response = browser_of(admin).get(change_url(contest))

    assert response.status_code == 200
    prefixes = [
        inline.formset.prefix for inline in response.context["inline_admin_formsets"]
    ]
    assert prefixes == ["organizer_links", "themes"]
    assert set(response.context["adminform"].form.fields) >= {
        "title",
        "start_date",
        "notice_html",
        "club_visible",
    }


def test_a_superuser_adds_a_marked_organizer_in_the_contest_admin():
    admin = create_user("admin", superuser=True)
    contest = organized_contest(creator=admin)
    organizer = create_user("organizer", organizer=True)

    response = browser_of(admin).post(
        change_url(contest), superuser_form_data(contest, organizer)
    )

    assert response.status_code == 302
    assert list(contest.organizers.all()) == [organizer]


def test_the_contest_admin_refuses_an_unmarked_organizer():
    admin = create_user("admin", superuser=True)
    contest = organized_contest(creator=admin)
    entrant = create_user("entrant")

    response = browser_of(admin).post(
        change_url(contest), superuser_form_data(contest, entrant)
    )

    assert response.status_code == 200
    (organizers, _themes) = response.context["inline_admin_formsets"]
    assert organizers.formset.errors == [
        {
            "organizer": [
                "Only an account marked as an organizer can organize a contest."
            ]
        }
    ]
    assert not Organizer.objects.exists()


def test_a_superuser_saves_a_contest_whose_organizer_lost_the_mark():
    admin = create_user("admin", superuser=True)
    organizer = create_user("organizer", organizer=True)
    contest = organized_contest(organizer)
    organizer.is_organizer = False
    organizer.save()
    link = Organizer.objects.get()
    data = {
        **superuser_form_data(contest),
        **management_form("organizer_links", total=1, initial=1),
        "organizer_links-0-id": str(link.pk),
        "organizer_links-0-contest": str(contest.pk),
        "organizer_links-0-organizer": str(organizer.pk),
        "title": "Renamed",
    }

    response = browser_of(admin).post(change_url(contest), data)

    assert response.status_code == 302
    contest.refresh_from_db()
    assert contest.title == "Renamed"
    assert list(contest.organizers.all()) == [organizer]


def test_the_contest_admin_refuses_repointing_a_link_to_an_unmarked_account():
    admin = create_user("admin", superuser=True)
    organizer = create_user("organizer", organizer=True)
    contest = organized_contest(organizer)
    link = Organizer.objects.get()
    entrant = create_user("entrant")
    data = {
        **superuser_form_data(contest),
        **management_form("organizer_links", total=1, initial=1),
        "organizer_links-0-id": str(link.pk),
        "organizer_links-0-contest": str(contest.pk),
        "organizer_links-0-organizer": str(entrant.pk),
    }

    response = browser_of(admin).post(change_url(contest), data)

    assert response.status_code == 200
    (organizers, _themes) = response.context["inline_admin_formsets"]
    assert organizers.formset.errors == [
        {
            "organizer": [
                "Only an account marked as an organizer can organize a contest."
            ]
        }
    ]
    assert list(contest.organizers.all()) == [organizer]


def autocomplete(browser, term=""):
    """Return the emails that the organizer autocomplete offers."""
    response = browser.get(
        "/django-admin/autocomplete/",
        {
            "app_label": "contests",
            "model_name": "organizer",
            "field_name": "organizer",
            "term": term,
        },
    )
    assert response.status_code == 200
    return [result["text"] for result in json.loads(response.content)["results"]]


def test_the_organizer_autocomplete_offers_only_marked_accounts():
    admin = create_user("admin", superuser=True)
    create_user("entrant")
    create_user("organizer", organizer=True)
    create_user("second-organizer", organizer=True)
    browser = browser_of(admin)

    assert autocomplete(browser) == [
        "organizer@example.org",
        "second-organizer@example.org",
    ]
    assert autocomplete(browser, "second") == ["second-organizer@example.org"]
    # The account list still finds every account.
    response = browser.get("/django-admin/accounts/user/", {"q": "entrant"})
    assert [account.email for account in response.context["cl"].result_list] == [
        "entrant@example.org"
    ]


def test_staff_cannot_use_the_organizer_autocomplete():
    account = staff("organizer")

    response = browser_of(account).get(
        "/django-admin/autocomplete/",
        {"app_label": "contests", "model_name": "organizer", "field_name": "organizer"},
    )

    assert response.status_code == 403


def test_validation_refuses_a_judge_of_the_contest_as_its_organizer():
    contest = organized_contest(creator=create_user("creator"))
    judge = create_user("judge", organizer=True)
    Judge.objects.create(contest=contest, judge=judge)

    with pytest.raises(ValidationError) as error:
        Organizer(contest=contest, organizer=judge).full_clean()

    assert error.value.message_dict == {
        "organizer": ["A judge of this contest cannot also organize it."]
    }


def test_saving_refuses_a_judge_of_the_contest_as_its_organizer():
    contest = organized_contest(creator=create_user("creator"))
    judge = create_user("judge", organizer=True)
    Judge.objects.create(contest=contest, judge=judge)

    with pytest.raises(ValidationError):
        Organizer.objects.create(contest=contest, organizer=judge)

    assert not Organizer.objects.exists()


def test_a_judge_of_another_contest_organizes_this_one():
    contest = organized_contest(creator=create_user("creator"))
    account = create_user("account", organizer=True)
    Judge.objects.create(
        contest=organized_contest(creator=create_user("other")), judge=account
    )

    Organizer(contest=contest, organizer=account).full_clean()
    Organizer.objects.create(contest=contest, organizer=account)

    assert list(contest.organizers.all()) == [account]


def test_the_contest_admin_refuses_a_judge_of_the_contest_as_its_organizer():
    admin = create_user("admin", superuser=True)
    contest = organized_contest(creator=admin)
    judge = create_user("judge", organizer=True)
    Judge.objects.create(contest=contest, judge=judge)

    response = browser_of(admin).post(
        change_url(contest), superuser_form_data(contest, judge)
    )

    assert response.status_code == 200
    (organizers, _themes) = response.context["inline_admin_formsets"]
    assert organizers.formset.errors == [
        {"organizer": ["A judge of this contest cannot also organize it."]}
    ]
    assert not Organizer.objects.exists()
