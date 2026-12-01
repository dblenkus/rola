"""Name sites by host name, tell a request's site, and link emails back to it."""

import pytest
from django.core import mail
from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction
from django.http.request import split_domain_port
from django.test import Client, RequestFactory, override_settings
from django.urls import reverse
from rest_framework.test import APIClient

from rola.accounts.api.site import request_host, request_site
from rola.accounts.models import Site, User, frontend_url, validate_host_name
from tests.factories import (
    CLUB_HOST,
    create_user,
    first_link,
    on_host,
    registration,
)

pytestmark = pytest.mark.django_db


# validate_host_name relies on this undocumented Django function, so its
# behaviour is pinned here: a Django upgrade that changes it fails first.
@pytest.mark.parametrize(
    ("host", "domain"),
    [
        ("club.example.org", "club.example.org"),
        ("Club.Example.ORG", "club.example.org"),
        ("club.example.org:8443", "club.example.org"),
        ("club.example.org.", "club.example.org"),
        ("[::1]:8000", "[::1]"),
        ("https://club.example.org", ""),
        ("club example.org", ""),
        ("", ""),
    ],
)
def test_split_domain_port_lowercases_and_drops_the_port_and_trailing_dot(host, domain):
    assert split_domain_port(host)[0] == domain


@pytest.mark.parametrize(
    "value", ["club.example.org", "localhost", "192.0.2.10", "[::1]"]
)
@override_settings(ROLA_FRONTEND_URL="https://photos.example.org")
def test_host_name_as_a_request_names_it_is_accepted(value):
    validate_host_name(value)
    Site(host_name=value).full_clean()


@pytest.mark.parametrize(
    "value",
    [
        "Club.example.org",
        "club.example.org:8443",
        "club.example.org.",
        "https://club.example.org",
        "club.example.org/path",
        "",
    ],
)
def test_host_name_written_otherwise_is_refused(value):
    with pytest.raises(ValidationError):
        validate_host_name(value)
    with pytest.raises(ValidationError) as error:
        Site(host_name=value).full_clean()
    assert "host_name" in error.value.message_dict


@pytest.mark.parametrize("value", ["Club.Example.org", ""])
def test_the_database_refuses_a_host_name_that_no_request_matches(value):
    # save() skips the validator, so the database refuses upper case and an
    # empty value itself.
    with pytest.raises(IntegrityError), transaction.atomic():
        Site.objects.create(host_name=value)
    assert not Site.objects.exists()


def test_host_names_differing_only_in_case_cannot_coexist():
    Site.objects.create(host_name=CLUB_HOST)
    with pytest.raises(IntegrityError), transaction.atomic():
        Site.objects.create(host_name=CLUB_HOST.upper())


def test_site_reads_as_its_host_name():
    assert str(Site(host_name=CLUB_HOST)) == CLUB_HOST


@pytest.mark.parametrize("header", ["Club.Example.org", "club.example.org:8443"])
def test_request_host_is_lower_case_without_a_port(settings, header):
    settings.ALLOWED_HOSTS = [CLUB_HOST]
    request = RequestFactory().get("/", HTTP_HOST=header)
    assert request_host(request) == CLUB_HOST


def test_request_site_is_the_row_of_the_host_name_or_none(club_site, settings):
    settings.ALLOWED_HOSTS = [*settings.ALLOWED_HOSTS, "photos.example.org"]
    club = RequestFactory().get("/", HTTP_HOST="Club.Example.org:443")
    main = RequestFactory().get("/", HTTP_HOST="photos.example.org")
    assert request_site(club) == club_site
    assert request_site(main) is None


@override_settings(ROLA_FRONTEND_URL="https://photos.example.org/")
def test_frontend_url_is_the_site_or_the_configured_main_address():
    assert frontend_url(Site(host_name=CLUB_HOST)) == f"https://{CLUB_HOST}"
    assert frontend_url(None) == "https://photos.example.org"


@pytest.mark.parametrize(
    ("main", "address"),
    [
        ("http://localhost:8080", f"http://{CLUB_HOST}:8080"),
        ("https://photos.example.org", f"https://{CLUB_HOST}"),
        ("https://photos.example.org/", f"https://{CLUB_HOST}"),
        ("https://example.org:8443/rola/", f"https://{CLUB_HOST}:8443/rola"),
    ],
)
def test_a_site_is_reached_the_way_the_main_site_is(settings, main, address):
    settings.ROLA_FRONTEND_URL = main
    assert frontend_url(Site(host_name=CLUB_HOST)) == address
    assert frontend_url(None) == main.rstrip("/")


@pytest.mark.parametrize(
    "main",
    ["https://photos.example.org", "http://Photos.Example.org:8080/rola/"],
)
def test_a_site_for_the_main_host_name_is_refused(settings, main):
    settings.ROLA_FRONTEND_URL = main
    with pytest.raises(ValidationError) as error:
        Site(host_name="photos.example.org").full_clean()
    assert "main site" in error.value.message_dict["host_name"][0]
    Site(host_name=CLUB_HOST).full_clean()


def test_the_admin_refuses_a_site_for_the_main_host_name(settings):
    settings.ROLA_FRONTEND_URL = "https://photos.example.org"
    browser = Client()
    browser.force_login(create_user("admin", superuser=True))

    response = browser.post(
        "/django-admin/accounts/site/add/", {"host_name": "photos.example.org"}
    )

    assert response.status_code == 200
    assert response.context["adminform"].form.errors["host_name"]
    assert not Site.objects.exists()


@override_settings(ROLA_FRONTEND_URL="https://photos.example.org")
def test_activation_link_returns_to_the_site_of_the_registration(
    club_site, address, django_capture_on_commit_callbacks
):
    with django_capture_on_commit_callbacks(execute=True):
        response = on_host(APIClient()).post(
            reverse("user-list"), registration("new@example.com", address)
        )
    assert response.status_code == 202
    assert first_link(mail.outbox[0]).startswith(
        f"https://{CLUB_HOST}/register/activate?"
    )


@override_settings(ROLA_FRONTEND_URL="https://photos.example.org")
def test_existing_account_link_returns_to_the_site_of_the_registration(
    club_site, account, address, django_capture_on_commit_callbacks
):
    with django_capture_on_commit_callbacks(execute=True):
        response = on_host(APIClient()).post(
            reverse("user-list"), registration(account.email, address)
        )
    assert response.status_code == 202
    assert User.objects.filter(email__iexact=account.email).count() == 1
    assert first_link(mail.outbox[0]).startswith(f"https://{CLUB_HOST}/password-reset?")


@override_settings(ROLA_FRONTEND_URL="https://photos.example.org")
def test_recovery_link_returns_to_the_site_of_the_request(
    club_site, account, django_capture_on_commit_callbacks
):
    with django_capture_on_commit_callbacks(execute=True):
        response = on_host(APIClient()).post(
            reverse("password-reset-request-list"), {"email": account.email}
        )
    assert response.status_code == 202
    assert first_link(mail.outbox[0]).startswith(f"https://{CLUB_HOST}/password-reset?")


@override_settings(ROLA_FRONTEND_URL="https://photos.example.org")
def test_links_on_a_host_name_without_a_site_go_to_the_main_site(
    club_site, account, settings, django_capture_on_commit_callbacks
):
    # A host name that the deployment accepts but that has no site is another
    # name of the main site, so the link never repeats the request's host.
    settings.ALLOWED_HOSTS = [*settings.ALLOWED_HOSTS, "alias.example.org"]
    with django_capture_on_commit_callbacks(execute=True):
        response = on_host(APIClient(), "alias.example.org").post(
            reverse("password-reset-request-list"), {"email": account.email}
        )
    assert response.status_code == 202
    assert first_link(mail.outbox[0]).startswith(
        "https://photos.example.org/password-reset?"
    )
