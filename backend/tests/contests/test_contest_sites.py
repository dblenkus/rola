"""Show each host name only its site's contests, and keep the admin cross-site."""

from datetime import timedelta

import pytest
from django.contrib.auth.models import Permission
from django.db.models import ProtectedError
from django.test import Client
from django.utils import timezone

from rola.accounts.models import Site
from rola.contests.models import Contest
from tests.factories import CLUB_HOST, api_client, create_user, organized_contest

pytestmark = pytest.mark.django_db

CONTESTS = "/api/v1/contests"
CHANGELIST = "/django-admin/contests/contest/"


@pytest.fixture
def contests(club_site):
    """Create a contest of the main site and one of the club site."""
    organizer = create_user("organizer", organizer=True)
    return (
        organized_contest(organizer, title="Main"),
        organized_contest(organizer, title="Club", site=club_site),
    )


def titles(response):
    """Return the titles of the listed contests."""
    assert response.status_code == 200, response.data
    return [contest["title"] for contest in response.data["results"]]


def new_contest():
    """Return a valid creation request for a contest that starts tomorrow."""
    now = timezone.now()
    return {
        "title": "New contest",
        "start_date": (now + timedelta(days=1)).isoformat(),
        "end_date": (now + timedelta(days=2)).isoformat(),
        "publish_date": (now + timedelta(days=3)).isoformat(),
        "themes": [{"title": "Nature", "max_photos": 4}],
    }


@pytest.mark.parametrize("superuser", [False, True])
def test_each_host_name_lists_only_its_sites_contests(contests, superuser):
    account = create_user("admin", superuser=True) if superuser else None

    assert titles(api_client(account).get(CONTESTS)) == ["Main"]
    assert titles(api_client(account, host=CLUB_HOST).get(CONTESTS)) == ["Club"]


def test_a_contest_of_another_site_is_not_found(contests):
    main, club = contests

    assert api_client().get(f"{CONTESTS}/{club.pk}").status_code == 404
    assert api_client(host=CLUB_HOST).get(f"{CONTESTS}/{main.pk}").status_code == 404
    assert api_client().get(f"{CONTESTS}/{main.pk}").status_code == 200
    assert api_client(host=CLUB_HOST).get(f"{CONTESTS}/{club.pk}").status_code == 200


def test_a_contest_of_another_site_cannot_be_changed(contests):
    main, club = contests
    admin = create_user("admin", superuser=True)

    on_main = api_client(admin).patch(f"{CONTESTS}/{club.pk}", {"title": "Changed"})
    on_club = api_client(admin, host=CLUB_HOST).patch(
        f"{CONTESTS}/{main.pk}", {"title": "Changed"}
    )

    assert (on_main.status_code, on_club.status_code) == (404, 404)
    assert set(Contest.objects.values_list("title", flat=True)) == {"Main", "Club"}


def test_a_created_contest_belongs_to_the_site_of_the_request(club_site):
    organizer = create_user("organizer", organizer=True)

    on_club = api_client(organizer, host=CLUB_HOST).post(CONTESTS, new_contest())
    on_main = api_client(organizer).post(CONTESTS, new_contest())

    assert (on_club.status_code, on_main.status_code) == (201, 201)
    assert Contest.objects.get(pk=on_club.data["id"]).site == club_site
    assert Contest.objects.get(pk=on_main.data["id"]).site is None


def test_the_site_is_not_a_field_of_the_api(contests):
    main, _club = contests
    other = Site.objects.create(host_name="other.example.org")
    admin = create_user("admin", superuser=True)

    response = api_client(admin).patch(f"{CONTESTS}/{main.pk}", {"site": other.pk})

    assert response.status_code == 200
    assert "site" not in response.data
    main.refresh_from_db()
    assert main.site is None


def test_a_site_with_contests_cannot_be_deleted(contests, club_site):
    with pytest.raises(ProtectedError):
        club_site.delete()


def test_a_host_name_without_a_site_sees_the_main_sites_contests(contests):
    assert list(Contest.objects.on_host("alias.example.org")) == [contests[0]]
    assert list(Contest.objects.on_host(CLUB_HOST)) == [contests[1]]


def test_the_site_filter_adds_no_query(contests, django_assert_num_queries):
    with django_assert_num_queries(1):
        assert len(Contest.objects.on_host(CLUB_HOST)) == 1


def test_the_admin_lists_the_contests_of_every_site(contests, club_site):
    browser = Client()
    browser.force_login(create_user("admin", superuser=True))

    response = browser.get(CHANGELIST)
    filtered = browser.get(CHANGELIST, {"site__id__exact": club_site.pk})

    assert response.status_code == 200
    assert set(response.context["cl"].result_list) == set(contests)
    assert list(filtered.context["cl"].result_list) == [contests[1]]


def test_staff_cannot_change_the_site_of_a_contest(club_site):
    organizer = create_user("organizer", organizer=True)
    organizer.is_staff = True
    organizer.save()
    organizer.user_permissions.add(
        *Permission.objects.filter(content_type__app_label="contests")
    )
    contest = organized_contest(organizer)
    browser = Client()
    browser.force_login(organizer)

    response = browser.get(f"{CHANGELIST}{contest.pk}/change/")

    assert response.status_code == 200
    assert "site" not in response.context["adminform"].form.fields
    assert "site" in response.context["adminform"].readonly_fields


def test_only_superusers_manage_sites(club_site):
    staff = create_user("staff")
    staff.is_staff = True
    staff.save()
    staff.user_permissions.add(*Permission.objects.filter(codename__endswith="_site"))
    admin = Client()
    admin.force_login(create_user("admin", superuser=True))
    browser = Client()
    browser.force_login(staff)

    assert admin.get("/django-admin/accounts/site/").status_code == 200
    assert browser.get("/django-admin/accounts/site/").status_code == 403
